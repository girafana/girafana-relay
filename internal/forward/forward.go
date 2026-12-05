// Package forward is the relay in forwarding mode. The user runs it next to Alertmanager: it
// turns each webhook into a notification as the hosted relay would, seals it with the user's key
// and hands it to relay.girafana.app. That relay can deliver it to Apple but cannot read it, and
// this mode needs no Apple key, no account and no public address.
package forward

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"girafana-relay/internal/alerts"
	"girafana-relay/internal/seal"
)

// DefaultUpstream is the hosted relay that delivers sealed pushes to Apple.
const DefaultUpstream = "https://relay.girafana.app"

const (
	maxWebhookBody  = 2 << 20
	maxUpstreamBody = 64 << 10
	// maxPlaintext is the longest Message that seals to at most seal.MaxSealedLength characters:
	// base64 of a 12-byte nonce, the text and a 16-byte tag.
	maxPlaintext = seal.MaxSealedLength/4*3 - 12 - 16
)

// Options configures a Forwarder.
type Options struct {
	Upstream string   // base URL of the hosted relay
	Token    string   // the webhook token there (gfr_…), from the app
	Key      seal.Key // the seal key (gfk_…), from the app
	Client   *http.Client
	Now      func() time.Time
}

// Forwarder is the forwarding relay's http.Handler.
type Forwarder struct {
	upstream string
	token    string
	key      seal.Key
	client   *http.Client
	now      func() time.Time
	mux      *http.ServeMux
}

// New builds a Forwarder.
func New(opts Options) *Forwarder {
	f := &Forwarder{
		upstream: strings.TrimRight(opts.Upstream, "/"),
		token:    opts.Token,
		key:      opts.Key,
		client:   opts.Client,
		now:      opts.Now,
		mux:      http.NewServeMux(),
	}
	if f.upstream == "" {
		f.upstream = DefaultUpstream
	}
	if f.client == nil {
		f.client = &http.Client{Timeout: 25 * time.Second}
	}
	if f.now == nil {
		f.now = time.Now
	}
	f.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	f.mux.HandleFunc("POST /v1/webhook", f.webhook)
	f.mux.HandleFunc("POST /v1/test", f.test)
	return f
}

// Credentials is what Alertmanager or Grafana sends to this relay (Authorization: Bearer).
func (f *Forwarder) Credentials() string {
	return f.key.IngressToken()
}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	f.mux.ServeHTTP(w, r)
}

// Result is the hosted relay's answer to one sealed push.
type Result struct {
	Status int
	Body   []byte
}

// msgBadCredentials is what Alertmanager logs and Grafana shows when a request lacks the
// credentials the app gave out for this relay.
const msgBadCredentials = "missing or wrong credentials: copy the Alertmanager or Grafana settings from Girafana (Settings > Instant Push > your server > Your Own Relay)"

// authorized reports whether an Authorization header carries this relay's ingress token as a
// Bearer credential (the scheme in any case, as HTTP allows).
func (f *Forwarder) authorized(header string) bool {
	scheme, token, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), []byte(f.key.IngressToken())) == 1
}

func (f *Forwarder) webhook(w http.ResponseWriter, r *http.Request) {
	// Whatever posts here is sealed with the user's key and shown on their devices as real, so
	// only Alertmanager or Grafana, with the credentials from the app, may post.
	if !f.authorized(r.Header.Get("Authorization")) {
		refuse(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBody)
	var payload alerts.Webhook
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "request body is not valid JSON")
		return
	}
	n, ok := alerts.Summarize(payload)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]int{"delivered": 0})
		return
	}
	res, err := f.Send(r.Context(), n)
	if err != nil {
		// Alertmanager retries a 5xx, so a short outage loses nothing.
		log.Printf("forward status=%s alerts=%d: %v", n.Status, n.Count, err)
		writeError(w, http.StatusBadGateway, "could not reach "+f.upstream+", will retry")
		return
	}
	log.Printf("forward status=%s alerts=%d upstream=%d", n.Status, n.Count, res.Status)
	f.writeResult(w, res)
}

// test sends the test push for `girafana-relay -test`. It goes through the same credentials
// check as /v1/webhook, so the test also shows that the running relay refuses requests without
// them.
func (f *Forwarder) test(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(r.Header.Get("Authorization")) {
		refuse(w)
		return
	}
	res, err := f.SendTest(r.Context())
	if err != nil {
		log.Printf("test: %v", err)
		writeError(w, http.StatusBadGateway, "could not reach "+f.upstream)
		return
	}
	log.Printf("test upstream=%d", res.Status)
	f.writeResult(w, res)
}

func refuse(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="girafana-relay"`)
	writeError(w, http.StatusUnauthorized, msgBadCredentials)
}

// writeResult passes the hosted relay's answer on, so Alertmanager retries what it should.
func (f *Forwarder) writeResult(w http.ResponseWriter, res Result) {
	if hint := Hint(res.Status); hint != "" {
		log.Print(hint)
	}
	body := res.Body
	if !json.Valid(body) {
		body, _ = json.Marshal(map[string]string{"error": fmt.Sprintf("%s answered %d", f.upstream, res.Status)})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.Status)
	_, _ = w.Write(body)
}

// Hint explains the hosted relay's refusals in the log, where the user will look.
func Hint(status int) string {
	switch status {
	case http.StatusNotFound:
		return "relay.girafana.app doesn't recognize RELAY_FORWARD_TOKEN. Copy the configuration again from Girafana (Settings > Instant Push > your server > Your Own Relay), then run docker compose up -d."
	case http.StatusGone:
		return "No device receives alerts from this webhook anymore. Turn Instant Push back on in Girafana and copy the configuration again (Settings > Instant Push > your server > Your Own Relay), then run docker compose up -d."
	}
	return ""
}

// Send seals one notification and posts it to the hosted relay.
func (f *Forwarder) Send(ctx context.Context, n alerts.Notification) (Result, error) {
	env, err := f.Envelope(n)
	if err != nil {
		return Result{}, err
	}
	data, err := json.Marshal(env)
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.upstream+"/v1/sealed", bytes.NewReader(data))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := f.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody))
	if err != nil {
		return Result{}, err
	}
	return Result{Status: resp.StatusCode, Body: body}, nil
}

// SendTest sends a test notification to the user's devices, for `girafana-relay -test`.
func (f *Forwarder) SendTest(ctx context.Context) (Result, error) {
	return f.Send(ctx, alerts.Notification{
		Status:   alerts.Firing,
		Title:    "Test Push",
		Body:     "Your relay is working and can reach this device.",
		Count:    1,
		GroupKey: "test",
	})
}

// Envelope seals a notification. The text is shortened when needed so the push fits Apple's
// limit: the alert names first, then the body.
func (f *Forwarder) Envelope(n alerts.Notification) (seal.Envelope, error) {
	title := alerts.Clip(n.Title, alerts.MaxTitle)
	body := alerts.Clip(n.Body, alerts.MaxBody)
	names := n.PushNamesOf()
	sentAt := f.now().Unix()
	plain := alerts.Fit(len([]rune(body)), len(names), maxPlaintext, func(bodyLen, nameCount int) []byte {
		data, _ := json.Marshal(seal.Message{
			V:        seal.Version,
			SentAt:   sentAt,
			Status:   n.Status,
			Title:    title,
			Body:     alerts.Clip(body, bodyLen),
			Critical: n.Critical,
			Count:    n.Count,
			Alerts:   names[:nameCount],
		})
		return data
	})
	sealed, err := f.key.Seal(plain)
	if err != nil {
		return seal.Envelope{}, err
	}
	idParts := append([]string{"id", n.Status, n.GroupKey, n.Title, n.Body, strconv.Itoa(n.Count), strconv.FormatBool(n.Critical)}, n.Names...)
	return seal.Envelope{
		V:        seal.Version,
		ID:       f.key.Tag(idParts...),
		Collapse: f.key.Tag("collapse", n.GroupKey),
		Status:   n.Status,
		Critical: n.Critical,
		Sealed:   sealed,
	}, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
