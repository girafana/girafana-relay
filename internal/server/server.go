// Package server is the relay's HTTP API: devices register and subscribe to webhooks, and
// Alertmanager or Grafana posts alerts to a webhook, which become pushes.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"girafana-relay/internal/alerts"
	"girafana-relay/internal/apns"
	"girafana-relay/internal/ratelimit"
	"girafana-relay/internal/seal"
	"girafana-relay/internal/store"
)

// Messages the app shows as they are. Errors meant for Alertmanager or Grafana logs stay in
// lower-case log style.
const (
	msgTooMany        = "Too many requests. Wait a few minutes and try again."
	msgWebhookGone    = "This webhook no longer exists. Turn Instant Push off and on again to get a new URL."
	msgTooManyServers = "Instant Push is already on for 50 servers on this device, which is the limit. Turn it off for a server you don't need, then try again."

	// What a device shows for a sealed push when it cannot open the sealed text.
	msgSealedTitle         = "Alert Firing"
	msgSealedCriticalTitle = "Critical Alert"
	msgSealedResolvedTitle = "Alert Resolved"
	msgSealedBody          = "Open Girafana to see the details."

	msgSealedOnly = "this webhook accepts only sealed alerts from your Girafana relay; to send alerts directly, turn Instant Push off and on in Girafana and use the new webhook URL"
)

const (
	maxDeviceBody  = 8 << 10
	maxWebhookBody = 2 << 20
	maxPayload     = 4096
)

// Options configures a Server.
type Options struct {
	Store      *store.Store
	Sender     apns.Sender
	PublicURL  string // base URL that webhook URLs are built from, e.g. https://relay.girafana.app
	TrustProxy bool   // take the client address from X-Real-IP / X-Forwarded-For
}

// Server is the relay's http.Handler.
type Server struct {
	store      *store.Store
	sender     apns.Sender
	publicURL  string
	trustProxy bool
	mux        *http.ServeMux
	now        func() time.Time

	registerLimit *ratelimit.Limiter
	deviceLimit   *ratelimit.Limiter
	testLimit     *ratelimit.Limiter
	webhookLimit  *ratelimit.Limiter
	retries       *retryLog
}

// New builds the handler.
func New(opts Options) *Server {
	s := &Server{
		store:         opts.Store,
		sender:        opts.Sender,
		publicURL:     strings.TrimRight(opts.PublicURL, "/"),
		trustProxy:    opts.TrustProxy,
		mux:           http.NewServeMux(),
		now:           time.Now,
		registerLimit: ratelimit.New(10, 20, time.Hour),
		deviceLimit:   ratelimit.New(30, 120, time.Minute),
		testLimit:     ratelimit.New(3, 10, 10*time.Minute),
		webhookLimit:  ratelimit.New(60, 120, time.Minute),
		retries:       newRetryLog(10 * time.Minute),
	}
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("POST /v1/devices", s.registerDevice)
	s.mux.HandleFunc("PUT /v1/devices/{id}", s.device(s.updateDevice))
	s.mux.HandleFunc("DELETE /v1/devices/{id}", s.device(s.deleteDevice))
	s.mux.HandleFunc("GET /v1/devices/{id}/subscriptions", s.device(s.listSubscriptions))
	s.mux.HandleFunc("POST /v1/devices/{id}/subscriptions", s.device(s.subscribe))
	s.mux.HandleFunc("DELETE /v1/devices/{id}/subscriptions/{hook}", s.device(s.unsubscribe))
	s.mux.HandleFunc("POST /v1/devices/{id}/test", s.device(s.test))
	s.mux.HandleFunc("POST /v1/webhook/{token}", s.webhook)
	s.mux.HandleFunc("POST /v1/webhook", s.webhook)
	s.mux.HandleFunc("POST /v1/sealed/{token}", s.sealed)
	s.mux.HandleFunc("POST /v1/sealed", s.sealed)
	return s
}

// Sweep forgets idle rate-limit keys and expired retry records. main calls it every few minutes.
func (s *Server) Sweep() {
	for _, l := range []*ratelimit.Limiter{s.registerLimit, s.deviceLimit, s.testLimit, s.webhookLimit} {
		l.Sweep()
	}
	s.retries.sweep()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// MARK: devices

type deviceRequest struct {
	Token       string `json:"token"`
	Environment string `json:"environment"`
	Platform    string `json:"platform"`
}

func (s *Server) registerDevice(w http.ResponseWriter, r *http.Request) {
	if !s.registerLimit.Allow(s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	var req deviceRequest
	if !decode(w, r, maxDeviceBody, &req) {
		return
	}
	d, secret, err := s.store.CreateDevice(req.Token, req.Environment, req.Platform)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"deviceId": d.ID, "deviceSecret": secret})
}

// device wraps handlers that act for one device: it checks the bearer secret and rate limit.
func (s *Server) device(next func(http.ResponseWriter, *http.Request, store.Device)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		d, err := s.store.Authenticate(id, bearer(r))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unknown device or wrong secret")
			return
		}
		if !s.deviceLimit.Allow(d.ID) {
			writeError(w, http.StatusTooManyRequests, msgTooMany)
			return
		}
		next(w, r, d)
	}
}

func (s *Server) updateDevice(w http.ResponseWriter, r *http.Request, d store.Device) {
	var req deviceRequest
	if !decode(w, r, maxDeviceBody, &req) {
		return
	}
	if _, err := s.store.UpdateDevice(d.ID, req.Token, req.Environment); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteDevice(w http.ResponseWriter, _ *http.Request, d store.Device) {
	if err := s.store.DeleteDevice(d.ID); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// MARK: subscriptions

type subscriptionJSON struct {
	HookID      string     `json:"hookId"`
	Ref         string     `json:"ref,omitempty"`
	Label       string     `json:"label,omitempty"`
	Critical    bool       `json:"critical"`
	Resolved    bool       `json:"resolved"`
	LastAlertAt *time.Time `json:"lastAlertAt,omitempty"`
	Devices     int        `json:"devices"`
	// Sealed is true once the user's own relay has used the webhook; it then takes nothing else.
	Sealed bool `json:"sealed"`
	// WebhookURL and JoinToken are only returned when the webhook is made. The relay keeps
	// neither, so they cannot be shown again.
	WebhookURL string `json:"webhookURL,omitempty"`
	JoinToken  string `json:"joinToken,omitempty"`
}

func toJSON(sub store.SubscriptionStatus) subscriptionJSON {
	return subscriptionJSON{
		HookID:      sub.HookID,
		Ref:         sub.Ref,
		Label:       sub.Label,
		Critical:    sub.Critical,
		Resolved:    sub.Resolved,
		LastAlertAt: seconds(sub.LastAlertAt),
		Devices:     sub.Subscribers,
		Sealed:      sub.Sealed,
	}
}

func (s *Server) listSubscriptions(w http.ResponseWriter, _ *http.Request, d store.Device) {
	list := []subscriptionJSON{}
	for _, sub := range s.store.Subscriptions(d.ID) {
		list = append(list, toJSON(sub))
	}
	// pushReady is false after APNs rejected the device's token; the app then sends a fresh one.
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": list, "pushReady": d.Token != ""})
}

type subscribeRequest struct {
	// JoinToken joins an existing webhook that another device of the same person made. Without
	// it, a new webhook is made.
	JoinToken string `json:"joinToken"`
	Ref       string `json:"ref"`
	Label     string `json:"label"`
	Critical  bool   `json:"critical"`
	Resolved  *bool  `json:"resolved"`
	// WebhookToken goes with JoinToken: when the relay lost the webhook, it is made again under
	// the same URL (see store.SubscribeOrRestore).
	WebhookToken string `json:"webhookToken"`
	// Sealed: the device saw the webhook locked to sealed alerts, so a joined or restored one is
	// locked again. OwnRelay: the user chose their own relay, which locks only a restored webhook
	// (see store.SubscriptionOptions).
	Sealed   bool `json:"sealed"`
	OwnRelay bool `json:"ownRelay"`
}

func (s *Server) subscribe(w http.ResponseWriter, r *http.Request, d store.Device) {
	var req subscribeRequest
	if !decode(w, r, maxDeviceBody, &req) {
		return
	}
	opts := store.SubscriptionOptions{
		Ref:      req.Ref,
		Label:    req.Label,
		Critical: req.Critical,
		Resolved: req.Resolved == nil || *req.Resolved,
		Sealed:   req.Sealed,
		OwnRelay: req.OwnRelay,
	}
	join := strings.TrimSpace(req.JoinToken)

	status := http.StatusOK
	var hookID, token string
	if join == "" {
		created, err := s.store.CreateHook(d.ID, opts)
		if err != nil {
			s.writeSubscribeError(w, err)
			return
		}
		hookID, token, join = created.ID, created.Token, created.JoinToken
		status = http.StatusCreated
	} else {
		if !strings.HasPrefix(join, store.JoinTokenPrefix) {
			writeError(w, http.StatusBadRequest, "joinToken is not a relay join token")
			return
		}
		hook, restored, err := s.store.SubscribeOrRestore(d.ID, join, strings.TrimSpace(req.WebhookToken), opts)
		if err != nil {
			s.writeSubscribeError(w, err)
			return
		}
		if restored {
			log.Printf("subscribe hook=%s: restored from the device's copy", short(hook.ID))
		}
		hookID = hook.ID
	}
	sub, err := s.store.Subscription(d.ID, hookID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := toJSON(sub)
	if status == http.StatusCreated {
		out.WebhookURL = s.webhookURL(token)
		out.JoinToken = join
	}
	writeJSON(w, status, out)
}

func (s *Server) writeSubscribeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, msgWebhookGone)
	case errors.Is(err, store.ErrLimit):
		writeError(w, http.StatusForbidden, msgTooManyServers)
	default:
		writeStoreError(w, err)
	}
}

func (s *Server) unsubscribe(w http.ResponseWriter, r *http.Request, d store.Device) {
	if err := s.store.Unsubscribe(d.ID, r.PathValue("hook")); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) webhookURL(token string) string {
	return s.publicURL + "/v1/webhook/" + token
}

// MARK: test push

type testRequest struct {
	HookID   string `json:"hookId"`
	Critical bool   `json:"critical"`
}

func (s *Server) test(w http.ResponseWriter, r *http.Request, d store.Device) {
	var req testRequest
	if !decode(w, r, maxDeviceBody, &req) {
		return
	}
	if !s.testLimit.Allow(d.ID) {
		writeError(w, http.StatusTooManyRequests, "Too many test pushes. Wait a few minutes and try again.")
		return
	}
	if d.Token == "" {
		writeError(w, http.StatusConflict, "This device isn't registered for Instant Push. Try again to register it.")
		return
	}
	sub := store.Subscription{HookID: req.HookID, Critical: req.Critical}
	if req.HookID != "" {
		found, err := s.store.Subscription(d.ID, req.HookID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		sub = found.Subscription
		sub.Critical = req.Critical
	}
	n := alerts.Notification{
		Status:   alerts.Firing,
		Title:    "Test Push",
		Body:     "Instant Push is working on this device.",
		Critical: req.Critical,
		Count:    1,
		GroupKey: "test",
	}
	if req.Critical {
		n.Title = "Critical Alert Test"
		n.Body = "Critical Alerts play a sound on this device, even when it's muted or a Focus is on."
	}
	res := s.push(r.Context(), d, sub, n)
	s.handleResult(d, res)
	switch res.Outcome {
	case apns.Delivered:
		writeJSON(w, http.StatusOK, map[string]any{"delivered": true})
	case apns.TokenInvalid:
		writeError(w, http.StatusGone, "This device's push registration has expired. Try again to renew it.")
	default:
		writeError(w, http.StatusBadGateway, "Apple didn't accept the notification ("+reasonText(res)+").")
	}
}

// MARK: webhook

// hookFor finds the webhook a request posts to, from the path or the Authorization header.
func (s *Server) hookFor(w http.ResponseWriter, r *http.Request) (store.Hook, []store.Target, bool) {
	token := r.PathValue("token")
	if token == "" {
		token = bearer(r)
	}
	if !strings.HasPrefix(token, store.HookTokenPrefix) {
		writeError(w, http.StatusNotFound, "unknown webhook")
		return store.Hook{}, nil, false
	}
	// Look the hook up before rate limiting, so made-up tokens cannot fill the limiter's memory.
	// nginx limits requests per address in front of this.
	hook, targets, err := s.store.HookByToken(token)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown webhook")
		return store.Hook{}, nil, false
	}
	if !s.webhookLimit.Allow(hook.ID) {
		writeError(w, http.StatusTooManyRequests, "too many alerts for this webhook, slow down")
		return store.Hook{}, nil, false
	}
	return hook, targets, true
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	hook, targets, ok := s.hookFor(w, r)
	if !ok {
		return
	}
	if hook.Sealed {
		// Once the user's own relay has used this webhook, it takes nothing else: someone who
		// learned the token cannot put text of their own on the user's devices.
		writeError(w, http.StatusForbidden, msgSealedOnly)
		return
	}
	n, ok := s.readWebhook(w, r)
	if !ok {
		return
	}
	if err := s.store.MarkAlert(hook.ID); err != nil {
		log.Printf("webhook hook=%s: mark alert: %v", short(hook.ID), err)
	}
	if n == nil {
		writeJSON(w, http.StatusOK, map[string]int{"delivered": 0})
		return
	}
	about := fmt.Sprintf("alerts=%d", n.Count)
	if n.Message {
		about = fmt.Sprintf("message priority=%d", n.Priority)
	}
	s.deliver(w, r, hook, targets, delivery{
		status: n.Status,
		key:    retryKey(hook.ID, *n),
		about:  about,
		push: func(t store.Target) apns.Push {
			return s.notificationPush(t.Device, t.Subscription, *n)
		},
	})
}

// readWebhook reads what was posted to a webhook. That is an Alertmanager or Grafana payload, or
// a message sent the way ntfy takes one: plain text with a title and priority in headers, or
// ntfy's JSON form. Every sender that already posts to ntfy can post here by changing only the
// URL. n is nil for an alert payload without alerts; ok is false when it answered with an error.
func (s *Server) readWebhook(w http.ResponseWriter, r *http.Request) (n *alerts.Notification, ok bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "could not read request body")
		}
		return nil, false
	}
	isJSON := false
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil {
		isJSON = mt == "application/json" || strings.HasSuffix(mt, "+json")
	}

	var fields map[string]json.RawMessage
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, &fields) == nil {
		_, hasAlerts := fields["alerts"]
		_, hasMessage := fields["message"]
		_, hasTitle := fields["title"]
		isMessage := hasMessage || hasTitle
		if !isMessage && !hasAlerts && !isJSON {
			// Text that happens to look like JSON, from a sender that didn't say it is: ntfy shows
			// it as it is, and so does the relay.
			return s.textMessage(w, r, body)
		}
		if hasAlerts || !isMessage {
			var payload alerts.Webhook
			if err := json.Unmarshal(trimmed, &payload); err != nil {
				writeError(w, http.StatusBadRequest, "request body is not a valid Alertmanager or Grafana payload")
				return nil, false
			}
			summary, found := alerts.Summarize(payload)
			if !found {
				return nil, true
			}
			return &summary, true
		}
		// ntfy's JSON form. Grafana's own payload has a "message" too, but always with "alerts".
		var m alerts.MessageJSON
		if err := json.Unmarshal(trimmed, &m); err != nil {
			writeError(w, http.StatusBadRequest, "request body is not valid message JSON: "+err.Error())
			return nil, false
		}
		msg, err := alerts.JSONMessage(m)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return nil, false
		}
		return &msg, true
	}
	if isJSON {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return nil, false
	}
	return s.textMessage(w, r, body)
}

func (s *Server) textMessage(w http.ResponseWriter, r *http.Request, body []byte) (*alerts.Notification, bool) {
	msg, err := alerts.TextMessage(r.Header, r.URL.Query(), body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return &msg, true
}

// sealed takes a notification from a relay the user runs: its text is sealed with a key only the
// user's devices have, so this relay delivers it without reading it.
func (s *Server) sealed(w http.ResponseWriter, r *http.Request) {
	hook, targets, ok := s.hookFor(w, r)
	if !ok {
		return
	}
	var env seal.Envelope
	if !decode(w, r, maxDeviceBody, &env) {
		return
	}
	if err := env.Check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.MarkAlert(hook.ID); err != nil {
		log.Printf("sealed hook=%s: mark alert: %v", short(hook.ID), err)
	}
	if !hook.Sealed {
		if err := s.store.MarkSealed(hook.ID); err != nil {
			log.Printf("sealed hook=%s: mark sealed: %v", short(hook.ID), err)
		}
	}
	s.deliver(w, r, hook, targets, delivery{
		status: env.Status,
		key:    sealedRetryKey(hook.ID, env),
		about:  "sealed",
		push: func(t store.Target) apns.Push {
			return s.sealedPush(t.Device, t.Subscription, env)
		},
	})
}

// delivery is one notification on its way to the devices of a webhook.
type delivery struct {
	status string // alerts.Firing or alerts.Resolved
	key    string // the same for every retry of this notification
	about  string // for the log, never alert content
	push   func(store.Target) apns.Push
}

// deliver sends a notification to every device of the webhook and answers the webhook call.
func (s *Server) deliver(w http.ResponseWriter, r *http.Request, hook store.Hook, targets []store.Target, d delivery) {
	if len(targets) == 0 {
		writeError(w, http.StatusGone, "no device can receive alerts from this webhook; open Girafana on an iPhone, iPad, or Mac to register again")
		return
	}

	// When a device could not be reached, the relay answers 502 and Alertmanager sends the same
	// webhook again. Devices that already got it are skipped on that retry, so their phone does
	// not ring twice.
	already := s.retries.delivered(d.key)

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var (
		mu                              sync.Mutex
		wg                              sync.WaitGroup
		delivered, skipped, retry, lost int
		reached                         []string
	)
	for _, t := range targets {
		if d.status == alerts.Resolved && !t.Subscription.Resolved {
			skipped++
			continue
		}
		if already[t.Device.ID] {
			mu.Lock()
			delivered++
			reached = append(reached, t.Device.ID)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(t store.Target) {
			defer wg.Done()
			res := s.sender.Send(ctx, d.push(t))
			s.handleResult(t.Device, res)
			mu.Lock()
			defer mu.Unlock()
			switch res.Outcome {
			case apns.Delivered:
				delivered++
				reached = append(reached, t.Device.ID)
			case apns.Retry:
				retry++
			default:
				lost++
			}
		}(t)
	}
	wg.Wait()

	log.Printf("webhook hook=%s status=%s %s delivered=%d skipped=%d retry=%d failed=%d",
		short(hook.ID), d.status, d.about, delivered, skipped, retry, lost)
	body := map[string]int{"delivered": delivered, "skipped": skipped, "failed": retry + lost}
	if retry > 0 {
		s.retries.remember(d.key, reached)
		writeJSON(w, http.StatusBadGateway, body)
		return
	}
	s.retries.forget(d.key)
	writeJSON(w, http.StatusOK, body)
}

// push sends one notification to one device.
func (s *Server) push(ctx context.Context, d store.Device, sub store.Subscription, n alerts.Notification) apns.Result {
	return s.sender.Send(ctx, s.notificationPush(d, sub, n))
}

func (s *Server) notificationPush(d store.Device, sub store.Subscription, n alerts.Notification) apns.Push {
	p := s.apnsPush(d, n.Status, BuildPayload(n, sub, n.Critical && sub.Critical), CollapseID(sub.HookID, n.GroupKey))
	if notificationLevel(n, false) == "passive" {
		// A low-priority message: no reason to wake the device for it.
		p.Priority = 5
	}
	return p
}

func (s *Server) sealedPush(d store.Device, sub store.Subscription, env seal.Envelope) apns.Push {
	return s.apnsPush(d, env.Status, BuildSealedPayload(env, sub, env.Critical && sub.Critical), CollapseID(sub.HookID, env.Collapse))
}

func (s *Server) apnsPush(d store.Device, status string, payload []byte, collapseID string) apns.Push {
	p := apns.Push{
		Token:      d.Token,
		Env:        d.Env,
		Payload:    payload,
		CollapseID: collapseID,
		Priority:   10,
		Expiration: s.now().Add(24 * time.Hour),
	}
	if status == alerts.Resolved {
		p.Priority = 5
		p.Expiration = s.now().Add(time.Hour)
	}
	return p
}

func (s *Server) handleResult(d store.Device, res apns.Result) {
	switch res.Outcome {
	case apns.TokenInvalid:
		if err := s.store.InvalidateToken(d.ID, d.Token); err != nil {
			log.Printf("device %s: invalidate token: %v", short(d.ID), err)
		}
	case apns.Delivered:
		s.store.MarkDelivered(d.ID)
		if res.Env != "" && res.Env != d.Env {
			if err := s.store.SetEnv(d.ID, d.Token, res.Env); err != nil {
				log.Printf("device %s: set env: %v", short(d.ID), err)
			}
		}
	case apns.Rejected, apns.Retry:
		log.Printf("device %s: apns %d %s", short(d.ID), res.Status, res.Reason)
	}
}

// BuildPayload makes the APNs JSON for one device, at most 4096 bytes. When it is too big, the
// alert names are cut first and the body after that.
func BuildPayload(n alerts.Notification, sub store.Subscription, critical bool) []byte {
	title := alerts.Clip(n.Title, alerts.MaxTitle)
	body := alerts.Clip(n.Body, alerts.MaxBody)
	names := n.PushNamesOf()
	return alerts.Fit(len([]rune(body)), len(names), maxPayload, func(bodyLen, nameCount int) []byte {
		return encodePayload(n, sub, critical, title, alerts.Clip(body, bodyLen), names[:nameCount])
	})
}

func encodePayload(n alerts.Notification, sub store.Subscription, critical bool, title, body string, names []string) []byte {
	info := map[string]any{
		"hook":   sub.HookID,
		"status": n.Status,
		"count":  n.Count,
		// When the relay sent it. A push that waited at Apple while the device was offline then
		// isn't taken for a newer firing of the same alert.
		"t": now().Unix(),
	}
	if len(names) > 0 {
		// The app's background check skips these alerts, because this push already showed them.
		info["alerts"] = names
	}
	if n.Message {
		info["kind"] = "message"
		info["priority"] = n.Priority
		if n.Click != "" {
			info["click"] = n.Click
		}
	}
	return encode(aps(notificationLevel(n, critical), sub, title, body), info, sub)
}

// BuildSealedPayload makes the APNs JSON for a sealed notification. The title and body here are
// only what the device shows when it cannot open the sealed text; the app's notification
// extension replaces them with the real ones. The push itself is passive and silent: the relay
// can't check the sealed text, so only the extension, after opening it, makes it louder, up to
// "level" (what this device wants for it) and never past what the sealed text says.
func BuildSealedPayload(env seal.Envelope, sub store.Subscription, critical bool) []byte {
	title := msgSealedTitle
	switch {
	case env.Status == alerts.Resolved:
		title = msgSealedResolvedTitle
	case env.Critical:
		title = msgSealedCriticalTitle
	}
	info := map[string]any{
		"hook":   sub.HookID,
		"status": env.Status,
		"sealed": env.Sealed,
		"level":  level(env.Status, critical),
	}
	quiet := func() map[string]any { return aps("passive", sub, title, msgSealedBody) }
	data := encode(quiet(), info, sub)
	if len(data) > maxPayload {
		// Only a long server name can push it over; the app adds the name itself.
		sub.Label = ""
		data = encode(quiet(), info, sub)
	}
	return data
}

// aps is the part of a push iOS reads. mutable-content lets the app's notification extension
// open sealed text and note which alerts the push showed before the notification appears.
func aps(lvl string, sub store.Subscription, title, body string) map[string]any {
	a := map[string]any{
		"alert":              alertJSON(title, sub.Label, body),
		"thread-id":          sub.HookID,
		"mutable-content":    1,
		"interruption-level": lvl,
	}
	switch lvl {
	case "critical":
		a["sound"] = map[string]any{"critical": 1, "name": "default", "volume": 1.0}
	case "time-sensitive", "active":
		a["sound"] = "default"
	}
	return a
}

// level is how much a push may interrupt: resolved alerts quietly, critical ones through
// silent mode and Focus (only on devices that allow it), the rest as time sensitive.
func level(status string, critical bool) string {
	switch {
	case status == alerts.Resolved:
		return "passive"
	case critical:
		return "critical"
	default:
		return "time-sensitive"
	}
}

// notificationLevel is level for an alert. A message follows its ntfy priority: 1 and 2 arrive
// quietly, 3 as an ordinary notification, 4 as time sensitive, and 5 like a critical alert.
func notificationLevel(n alerts.Notification, critical bool) string {
	if n.Message && n.Status != alerts.Resolved {
		switch n.Priority {
		case alerts.PriorityMin, alerts.PriorityLow:
			return "passive"
		case alerts.PriorityDefault:
			return "active"
		}
	}
	return level(n.Status, critical)
}

// now is the relay's clock, replaced in tests.
var now = time.Now

func encode(aps, info map[string]any, sub store.Subscription) []byte {
	payload := map[string]any{"aps": aps, "girafana": info}
	if sub.Ref != "" {
		// The app opens this server's alerts when the notification is tapped.
		payload["serverID"] = sub.Ref
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
	return []byte(strings.TrimSuffix(buf.String(), "\n"))
}

func alertJSON(title, subtitle, body string) map[string]string {
	a := map[string]string{}
	if title != "" {
		// A message may come without a title; then the device shows only its text.
		a["title"] = title
	}
	if subtitle != "" {
		a["subtitle"] = subtitle
	}
	if body != "" {
		a["body"] = body
	}
	return a
}

// CollapseID keeps one notification per alert group on the device: a later push for the same
// group (more alerts firing, or resolved) replaces the earlier one.
func CollapseID(hookID, groupKey string) string {
	sum := sha256.Sum256([]byte(hookID + "|" + groupKey))
	return hex.EncodeToString(sum[:16])
}

// MARK: helpers

// clientIP is the key for per-address limits: the IPv4 address, or the /64 network of an IPv6
// address, since one connection usually holds a whole /64.
func (s *Server) clientIP(r *http.Request) string {
	raw := ""
	if s.trustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			raw = ip
		} else if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			raw = strings.TrimSpace(strings.Split(fwd, ",")[0])
		}
	}
	if raw == "" {
		raw = r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			raw = host
		}
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return addr.String()
	}
	return prefix.String()
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unknown device or wrong secret")
	default:
		log.Printf("store: %v", err)
		writeError(w, http.StatusInternalServerError, "Instant Push couldn't complete the request. Try again later.")
	}
}

func reasonText(res apns.Result) string {
	if res.Reason != "" {
		return res.Reason
	}
	return fmt.Sprintf("status %d", res.Status)
}

// seconds drops sub-second precision, so clients can parse the time as plain ISO 8601.
func seconds(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.Truncate(time.Second)
	return &v
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// MARK: retries

// retryLog remembers, per webhook call, which devices a push already reached while the relay
// asked Alertmanager to retry. Entries exist only between a 502 and the retry that follows it.
type retryLog struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]retryEntry
	now     func() time.Time
}

type retryEntry struct {
	devices map[string]bool
	expires time.Time
}

const maxRetryEntries = 10000

func newRetryLog(ttl time.Duration) *retryLog {
	return &retryLog{ttl: ttl, entries: map[string]retryEntry{}, now: time.Now}
}

// retryKey identifies one webhook call by its content: a retry carries the same alerts, while a
// change in the group (another alert firing, or one resolving) makes a new key.
func retryKey(hookID string, n alerts.Notification) string {
	h := sha256.New()
	for _, part := range append([]string{hookID, n.Status, n.GroupKey, n.Title, n.Body, fmt.Sprint(n.Count, n.Critical)}, n.Names...) {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sealedRetryKey identifies a sealed notification by the id the user's relay gave it, which is
// the same on every retry.
func sealedRetryKey(hookID string, env seal.Envelope) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{hookID, "sealed", env.ID, env.Status, fmt.Sprint(env.Critical)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (l *retryLog) delivered(key string) map[string]bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok || l.now().After(e.expires) {
		return nil
	}
	out := make(map[string]bool, len(e.devices))
	for id := range e.devices {
		out[id] = true
	}
	return out
}

func (l *retryLog) remember(key string, devices []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= maxRetryEntries {
			return
		}
		e = retryEntry{devices: map[string]bool{}}
	}
	for _, id := range devices {
		e.devices[id] = true
	}
	e.expires = l.now().Add(l.ttl)
	l.entries[key] = e
}

func (l *retryLog) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *retryLog) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for key, e := range l.entries {
		if now.After(e.expires) {
			delete(l.entries, key)
		}
	}
}
