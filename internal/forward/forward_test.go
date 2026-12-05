package forward

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"girafana-relay/internal/alerts"
	"girafana-relay/internal/apns"
	"girafana-relay/internal/seal"
	"girafana-relay/internal/server"
	"girafana-relay/internal/store"
)

type sender struct {
	mu     sync.Mutex
	pushes []apns.Push
	result func(apns.Push) apns.Result
}

func (s *sender) Send(_ context.Context, p apns.Push) apns.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pushes = append(s.pushes, p)
	if s.result != nil {
		return s.result(p)
	}
	return apns.Result{Outcome: apns.Delivered, Status: 200, Env: p.Env}
}

func (s *sender) take() []apns.Push {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.pushes
	s.pushes = nil
	return out
}

// setup runs a hosted relay with two devices on one webhook, and a forwarding relay in front.
type setup struct {
	t       *testing.T
	store   *store.Store
	sender  *sender
	hosted  *httptest.Server
	fwd     *Forwarder
	key     seal.Key
	token   string
	devices []string
}

func newSetup(t *testing.T) *setup {
	st, _ := store.Open("")
	snd := &sender{}
	hosted := httptest.NewServer(server.New(server.Options{Store: st, Sender: snd, PublicURL: "https://relay.test"}))
	t.Cleanup(hosted.Close)

	phone, _, err := st.CreateDevice(strings.Repeat("a", 64), "production", "ios")
	if err != nil {
		t.Fatal(err)
	}
	mac, _, _ := st.CreateDevice(strings.Repeat("b", 64), "production", "macos")
	hook, err := st.CreateHook(phone.ID, store.SubscriptionOptions{Ref: "server-1", Critical: true, Resolved: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Subscribe(mac.ID, hook.JoinToken, store.SubscriptionOptions{Ref: "server-1", Resolved: false}); err != nil {
		t.Fatal(err)
	}
	key := seal.NewKey()
	return &setup{
		t: t, store: st, sender: snd, hosted: hosted, key: key, token: hook.Token,
		devices: []string{phone.ID, mac.ID},
		fwd:     New(Options{Upstream: hosted.URL, Token: hook.Token, Key: key, Now: func() time.Time { return time.Unix(1764800000, 0) }}),
	}
}

func (s *setup) post(handler http.Handler, path, body string) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.postAs(handler, path, body, "")
}

func (s *setup) postAs(handler http.Handler, path, body, authorization string) *httptest.ResponseRecorder {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

// forward posts a webhook to a forwarding relay the way the app tells Alertmanager to.
func (s *setup) forward(fwd http.Handler, body string) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.postAs(fwd, "/v1/webhook", body, "Bearer "+s.key.IngressToken())
}

const criticalWebhook = `{"version":"4","status":"firing","groupKey":"{}:{alertname=\"DiskFull\"}","alerts":[
 {"status":"firing","labels":{"alertname":"DiskFull","severity":"critical","instance":"db-1"},"annotations":{"summary":"Disk / on db-1 is 97% full."}}]}`

func payloadOf(t *testing.T, p apns.Push) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(p.Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSealedAlertReachesDevicesUnread(t *testing.T) {
	s := newSetup(t)
	w := s.forward(s.fwd, criticalWebhook)
	if w.Code != http.StatusOK {
		t.Fatalf("forward = %d %s", w.Code, w.Body)
	}
	pushes := s.sender.take()
	if len(pushes) != 2 {
		t.Fatalf("pushes = %d", len(pushes))
	}
	for _, p := range pushes {
		raw := string(p.Payload)
		if strings.Contains(raw, "DiskFull") || strings.Contains(raw, "db-1") {
			t.Fatalf("the hosted relay sent readable alert text: %s", raw)
		}
		if len(p.Payload) > 4096 {
			t.Fatalf("payload is %d bytes", len(p.Payload))
		}
		m := payloadOf(t, p)
		aps := m["aps"].(map[string]any)
		if aps["mutable-content"] != float64(1) {
			t.Fatal("no mutable-content, so the app cannot open it")
		}
		if title := aps["alert"].(map[string]any)["title"]; title != "Critical Alert" {
			t.Fatalf("fallback title = %v", title)
		}
		// The hosted relay can't check sealed text, so the push itself must not interrupt.
		if aps["interruption-level"] != "passive" || aps["sound"] != nil {
			t.Fatalf("sealed push interrupts by itself: %v", aps)
		}
		info := m["girafana"].(map[string]any)
		plain, err := s.key.Open(info["sealed"].(string))
		if err != nil {
			t.Fatal(err)
		}
		var msg seal.Message
		_ = json.Unmarshal(plain, &msg)
		if msg.Title != "Critical Alert: DiskFull" || msg.Body != "Disk / on db-1 is 97% full." || !msg.Critical ||
			msg.SentAt != 1764800000 || len(msg.Alerts) != 1 || msg.Alerts[0] != "DiskFull" {
			t.Fatalf("message = %+v", msg)
		}
		if m["serverID"] != "server-1" {
			t.Fatalf("serverID = %v", m["serverID"])
		}
	}
	// Only the phone allowed Critical Alerts; the extension raises each push to its hint.
	levels := map[string]string{}
	for _, p := range pushes {
		levels[p.Token[:1]], _ = payloadOf(t, p)["girafana"].(map[string]any)["level"].(string)
	}
	if levels["a"] != "critical" || levels["b"] != "time-sensitive" {
		t.Fatalf("levels = %v", levels)
	}
	if pushes[0].CollapseID != pushes[1].CollapseID || pushes[0].CollapseID == "" {
		t.Fatal("collapse ids differ between devices")
	}
}

func TestSealedWebhookRefusesPlainAlerts(t *testing.T) {
	s := newSetup(t)
	hosted := s.hosted.Config.Handler

	// Before the own relay is used, a plain post still works.
	if w := s.post(hosted, "/v1/webhook/"+s.token, criticalWebhook); w.Code != http.StatusOK {
		t.Fatalf("plain post = %d", w.Code)
	}
	s.forward(s.fwd, criticalWebhook)
	s.sender.take()

	w := s.post(hosted, "/v1/webhook/"+s.token, criticalWebhook)
	if w.Code != http.StatusForbidden {
		t.Fatalf("plain post after sealed = %d", w.Code)
	}
	if len(s.sender.take()) != 0 {
		t.Fatal("a plain post was delivered after the webhook was sealed")
	}
	subs := s.store.Subscriptions(s.devices[0])
	if len(subs) != 1 || !subs[0].Sealed {
		t.Fatalf("subscriptions = %+v", subs)
	}
}

// girafana-relay -test goes through /v1/test, which checks credentials like /v1/webhook.
func TestTestPushNeedsCredentialsToo(t *testing.T) {
	s := newSetup(t)
	if w := s.postAs(s.fwd, "/v1/test", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("without credentials = %d", w.Code)
	}
	if n := len(s.sender.take()); n != 0 {
		t.Fatalf("%d pushes without credentials", n)
	}
	if w := s.postAs(s.fwd, "/v1/test", "", "Bearer "+s.fwd.Credentials()); w.Code != http.StatusOK {
		t.Fatalf("with credentials = %d %s", w.Code, w.Body)
	}
	if n := len(s.sender.take()); n != 2 {
		t.Fatalf("test pushes = %d, want one per device", n)
	}
}

func TestResolvedGoesOnlyToDevicesThatWantIt(t *testing.T) {
	s := newSetup(t)
	resolved := strings.ReplaceAll(criticalWebhook, `"firing"`, `"resolved"`)
	if w := s.forward(s.fwd, resolved); w.Code != http.StatusOK {
		t.Fatalf("forward = %d %s", w.Code, w.Body)
	}
	pushes := s.sender.take()
	if len(pushes) != 1 || pushes[0].Token != strings.Repeat("a", 64) {
		t.Fatalf("pushes = %+v", pushes)
	}
	m := payloadOf(t, pushes[0])
	aps := m["aps"].(map[string]any)
	if aps["interruption-level"] != "passive" || aps["alert"].(map[string]any)["title"] != "Alert Resolved" {
		t.Fatalf("aps = %v", aps)
	}
	if level := m["girafana"].(map[string]any)["level"]; level != "passive" {
		t.Fatalf("level = %v", level)
	}
}

func TestOwnRelayTakesOnlyAlertsWithItsCredentials(t *testing.T) {
	s := newSetup(t)
	for name, auth := range map[string]string{
		"none":           "",
		"wrong":          "Bearer " + seal.NewKey().IngressToken(),
		"the seal key":   "Bearer " + s.key.String(),
		"without Bearer": s.key.IngressToken(),
	} {
		w := s.postAs(s.fwd, "/v1/webhook", criticalWebhook, auth)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d, want 401", name, w.Code)
		}
		if w.Header().Get("WWW-Authenticate") == "" || !strings.Contains(w.Body.String(), "Your Own Relay") {
			t.Fatalf("%s: no hint: %q %s", name, w.Header().Get("WWW-Authenticate"), w.Body)
		}
	}
	if n := len(s.sender.take()); n != 0 {
		t.Fatalf("%d pushes from requests without credentials", n)
	}
	if w := s.forward(s.fwd, criticalWebhook); w.Code != http.StatusOK {
		t.Fatalf("with credentials = %d %s", w.Code, w.Body)
	}
}

func TestRetryReachesOnlyDevicesThatMissedIt(t *testing.T) {
	s := newSetup(t)
	macToken := strings.Repeat("b", 64)
	s.sender.result = func(p apns.Push) apns.Result {
		if p.Token == macToken {
			return apns.Result{Outcome: apns.Retry, Status: 503}
		}
		return apns.Result{Outcome: apns.Delivered, Status: 200, Env: p.Env}
	}
	if w := s.forward(s.fwd, criticalWebhook); w.Code != http.StatusBadGateway {
		t.Fatalf("first try = %d, want 502 so Alertmanager retries", w.Code)
	}
	s.sender.take()
	s.sender.result = nil

	// Alertmanager's retry is sealed again with a new nonce; the id still matches.
	if w := s.forward(s.fwd, criticalWebhook); w.Code != http.StatusOK {
		t.Fatalf("retry = %d", w.Code)
	}
	pushes := s.sender.take()
	if len(pushes) != 1 || pushes[0].Token != macToken {
		t.Fatalf("retry pushes = %d, want only the Mac", len(pushes))
	}
}

func TestUnknownTokenIsReported(t *testing.T) {
	s := newSetup(t)
	fwd := New(Options{Upstream: s.hosted.URL, Token: "gfr_unknown", Key: s.key})
	w := s.forward(fwd, criticalWebhook)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown token = %d", w.Code)
	}
	if Hint(w.Code) == "" {
		t.Fatal("no hint for the log")
	}
}

func TestUnreachableUpstreamAsksForRetry(t *testing.T) {
	s := newSetup(t)
	fwd := New(Options{Upstream: "http://127.0.0.1:1", Token: s.token, Key: s.key, Client: &http.Client{Timeout: time.Second}})
	if w := s.forward(fwd, criticalWebhook); w.Code != http.StatusBadGateway {
		t.Fatalf("unreachable = %d", w.Code)
	}
}

func TestHostedRelayChecksEnvelopes(t *testing.T) {
	s := newSetup(t)
	hosted := s.hosted.Config.Handler
	for _, body := range []string{
		`{"v":1,"id":"zz","collapse":"00112233445566778899","status":"firing","sealed":"AAAA"}`,
		`{"v":1,"id":"00112233445566778899","collapse":"00112233445566778899","status":"firing","sealed":"not base64"}`,
		`{"v":9,"id":"00112233445566778899","collapse":"00112233445566778899","status":"firing","sealed":""}`,
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/sealed", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+s.token)
		w := httptest.NewRecorder()
		hosted.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", body, w.Code)
		}
	}
	if len(s.sender.take()) != 0 {
		t.Fatal("a bad envelope was delivered")
	}
}

func TestLongAlertsStillFit(t *testing.T) {
	s := newSetup(t)
	var names []string
	for i := 0; i < 40; i++ {
		names = append(names, fmt.Sprintf("Alert%02d_%s", i, strings.Repeat("x", 120)))
	}
	n := alerts.Notification{
		Status: alerts.Firing, Title: strings.Repeat("T", 300), Body: strings.Repeat("😀", 900),
		Count: 40, GroupKey: "g", Names: names, Critical: true,
	}
	env, err := s.fwd.Envelope(n)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Check(); err != nil {
		t.Fatal(err)
	}
	plain, _ := s.key.Open(env.Sealed)
	var msg seal.Message
	_ = json.Unmarshal(plain, &msg)
	if len(msg.Alerts) == 0 || msg.Body == "" {
		t.Fatalf("cut more than needed: %d names, body %d", len(msg.Alerts), len([]rune(msg.Body)))
	}
	payload := server.BuildSealedPayload(env, store.Subscription{HookID: strings.Repeat("h", 24), Ref: strings.Repeat("r", 64), Label: strings.Repeat("L", 64)}, true)
	if len(payload) > 4096 {
		t.Fatalf("payload is %d bytes", len(payload))
	}
}
