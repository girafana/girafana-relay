package server

import (
	"bytes"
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
	"girafana-relay/internal/store"
)

type fakeSender struct {
	mu     sync.Mutex
	pushes []apns.Push
	result func(p apns.Push) apns.Result
}

func (f *fakeSender) Send(_ context.Context, p apns.Push) apns.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes = append(f.pushes, p)
	if f.result != nil {
		return f.result(p)
	}
	return apns.Result{Outcome: apns.Delivered, Status: 200, Env: p.Env}
}

func (f *fakeSender) take() []apns.Push {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.pushes
	f.pushes = nil
	return out
}

type harness struct {
	t      *testing.T
	srv    *Server
	sender *fakeSender
}

func newHarness(t *testing.T) *harness {
	st, _ := store.Open("")
	sender := &fakeSender{}
	return &harness{t: t, sender: sender, srv: New(Options{Store: st, Sender: sender, PublicURL: "https://relay.test/"})}
}

func (h *harness) do(method, path, secret string, body any) (int, map[string]any) {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if s, ok := body.(string); ok {
			buf.WriteString(s)
		} else {
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "192.0.2.1:1234"
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

type device struct{ id, secret string }

func (h *harness) register(token, env string) device {
	h.t.Helper()
	code, out := h.do("POST", "/v1/devices", "", map[string]string{"token": token, "environment": env, "platform": "ios"})
	if code != http.StatusCreated {
		h.t.Fatalf("register: %d %v", code, out)
	}
	return device{id: out["deviceId"].(string), secret: out["deviceSecret"].(string)}
}

var (
	phoneToken = strings.Repeat("ab", 32)
	macToken   = strings.Repeat("cd", 32)
)

const firingCritical = `{
  "version": "4", "status": "firing", "groupKey": "{}:{alertname=\"DiskFull\"}",
  "alerts": [{"status": "firing", "labels": {"alertname": "DiskFull", "severity": "critical"},
              "annotations": {"summary": "Disk / is 97% full"}, "fingerprint": "abc"}]
}`

const resolvedPayload = `{
  "version": "4", "status": "resolved", "groupKey": "{}:{alertname=\"DiskFull\"}",
  "alerts": [{"status": "resolved", "labels": {"alertname": "DiskFull", "severity": "critical"}, "fingerprint": "abc"}]
}`

func payloadOf(t *testing.T, p apns.Push) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(p.Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEndToEndFanOut(t *testing.T) {
	h := newHarness(t)
	phone := h.register(phoneToken, "production")
	mac := h.register(macToken, "development")

	// The phone makes the webhook, with Critical Alerts on.
	code, sub := h.do("POST", "/v1/devices/"+phone.id+"/subscriptions", phone.secret,
		map[string]any{"ref": "SERVER-UUID", "label": "Homelab", "critical": true})
	if code != http.StatusCreated {
		t.Fatalf("subscribe: %d %v", code, sub)
	}
	webhookURL := sub["webhookURL"].(string)
	if !strings.HasPrefix(webhookURL, "https://relay.test/v1/webhook/gfr_") {
		t.Fatalf("webhook URL %q", webhookURL)
	}
	if sub["resolved"] != true || sub["devices"] != float64(1) {
		t.Fatalf("new subscription %v", sub)
	}
	join, _ := sub["joinToken"].(string)
	if !strings.HasPrefix(join, "gfj_") {
		t.Fatalf("join token %q", join)
	}

	// The Mac joins with the join token it got through iCloud Keychain, without Critical Alerts
	// or resolved pushes.
	code, joined := h.do("POST", "/v1/devices/"+mac.id+"/subscriptions", mac.secret,
		map[string]any{"joinToken": join, "ref": "SERVER-UUID", "label": "Homelab", "resolved": false})
	if code != http.StatusOK || joined["hookId"] != sub["hookId"] || joined["devices"] != float64(2) {
		t.Fatalf("join: %d %v", code, joined)
	}
	if _, leaked := joined["joinToken"]; leaked {
		t.Fatal("joining must not hand out tokens again")
	}

	path := strings.TrimPrefix(webhookURL, "https://relay.test")
	code, out := h.do("POST", path, "", firingCritical)
	if code != http.StatusOK || out["delivered"] != float64(2) {
		t.Fatalf("webhook: %d %v", code, out)
	}
	pushes := h.sender.take()
	if len(pushes) != 2 {
		t.Fatalf("pushes %d", len(pushes))
	}
	for _, p := range pushes {
		m := payloadOf(t, p)
		aps := m["aps"].(map[string]any)
		alert := aps["alert"].(map[string]any)
		if alert["title"] != "Critical Alert: DiskFull" || alert["subtitle"] != "Homelab" || alert["body"] != "Disk / is 97% full" {
			t.Errorf("alert %v", alert)
		}
		if m["serverID"] != "SERVER-UUID" {
			t.Errorf("serverID %v", m["serverID"])
		}
		info := m["girafana"].(map[string]any)
		if names, _ := info["alerts"].([]any); len(names) != 1 || names[0] != "DiskFull" || info["status"] != "firing" {
			t.Errorf("girafana %v", info)
		}
		switch p.Token {
		case phoneToken:
			if aps["interruption-level"] != "critical" {
				t.Errorf("phone level %v", aps["interruption-level"])
			}
			sound := aps["sound"].(map[string]any)
			if sound["critical"] != float64(1) {
				t.Errorf("sound %v", sound)
			}
		case macToken:
			if aps["interruption-level"] != "time-sensitive" || aps["sound"] != "default" {
				t.Errorf("mac aps %v", aps)
			}
			if p.Env != "development" {
				t.Errorf("mac env %s", p.Env)
			}
		}
		if p.CollapseID == "" || len(p.CollapseID) > 64 || p.Priority != 10 {
			t.Errorf("push meta %+v", p)
		}
	}
	if pushes[0].CollapseID != pushes[1].CollapseID {
		t.Error("same group should share a collapse id")
	}

	// Resolved goes only to the device that wants it, quietly.
	code, out = h.do("POST", path, "", resolvedPayload)
	if code != http.StatusOK || out["delivered"] != float64(1) || out["skipped"] != float64(1) {
		t.Fatalf("resolved: %d %v", code, out)
	}
	pushes = h.sender.take()
	if len(pushes) != 1 || pushes[0].Token != phoneToken {
		t.Fatalf("resolved pushes %+v", pushes)
	}
	aps := payloadOf(t, pushes[0])["aps"].(map[string]any)
	if aps["interruption-level"] != "passive" || aps["sound"] != nil || pushes[0].Priority != 5 {
		t.Errorf("resolved aps %v", aps)
	}

	// The app sees that the webhook has received an alert.
	_, list := h.do("GET", "/v1/devices/"+phone.id+"/subscriptions", phone.secret, nil)
	subs := list["subscriptions"].([]any)
	first := subs[0].(map[string]any)
	if len(subs) != 1 || first["lastAlertAt"] == nil || first["devices"] != float64(2) || list["pushReady"] != true {
		t.Fatalf("subscriptions %v", list)
	}
	for _, key := range []string{"webhookURL", "joinToken"} {
		if _, leaked := first[key]; leaked {
			t.Fatalf("listing must not return %s", key)
		}
	}
}

func TestWebhookWithBearerToken(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	token := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test/v1/webhook/")
	code, _ := h.do("POST", "/v1/webhook", token, firingCritical)
	if code != http.StatusOK || len(h.sender.take()) != 1 {
		t.Fatalf("bearer webhook: %d", code)
	}
}

func TestAuthAndErrors(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")

	if code, _ := h.do("GET", "/v1/devices/"+d.id+"/subscriptions", "wrong", nil); code != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d", code)
	}
	if code, _ := h.do("GET", "/v1/devices/"+d.id+"/subscriptions", "", nil); code != http.StatusUnauthorized {
		t.Errorf("no secret: %d", code)
	}
	if code, _ := h.do("POST", "/v1/webhook/gfr_unknown", "", firingCritical); code != http.StatusNotFound {
		t.Errorf("unknown webhook: %d", code)
	}
	if code, _ := h.do("POST", "/v1/webhook/whatever", "", firingCritical); code != http.StatusNotFound {
		t.Errorf("malformed webhook token: %d", code)
	}
	if code, _ := h.do("POST", "/v1/devices", "", map[string]string{"token": "zz"}); code != http.StatusBadRequest {
		t.Errorf("bad token: %d", code)
	}
	if code, _ := h.do("POST", "/v1/devices", "", "{not json"); code != http.StatusBadRequest {
		t.Errorf("bad json: %d", code)
	}
	if code, _ := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret,
		map[string]any{"joinToken": "https://example.com/hook"}); code != http.StatusBadRequest {
		t.Errorf("not a join token: %d", code)
	}
	if code, out := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret,
		map[string]any{"joinToken": "gfj_gone"}); code != http.StatusNotFound || out["error"] != msgWebhookGone {
		t.Errorf("gone webhook: %d %v", code, out)
	}

	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")
	// The webhook URL cannot be used to listen to the webhook.
	token := strings.TrimPrefix(path, "/v1/webhook/")
	if code, _ := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret,
		map[string]any{"joinToken": token}); code != http.StatusBadRequest {
		t.Errorf("joined with the webhook token: %d", code)
	}
	big := `{"alerts":[{"labels":{"x":"` + strings.Repeat("a", maxWebhookBody) + `"}}]}`
	if code, _ := h.do("POST", path, "", big); code != http.StatusRequestEntityTooLarge {
		t.Errorf("too big: %d", code)
	}
}

func TestDeadTokenAndReRegistration(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")

	h.sender.result = func(apns.Push) apns.Result {
		return apns.Result{Outcome: apns.TokenInvalid, Status: 410, Reason: "Unregistered"}
	}
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusOK {
		t.Fatalf("first push after uninstall: %d", code)
	}
	if code, out := h.do("POST", path, "", firingCritical); code != http.StatusGone {
		t.Fatalf("no devices left should be 410, got %d %v", code, out)
	}
	// The app learns that it needs to send a fresh token.
	if _, list := h.do("GET", "/v1/devices/"+d.id+"/subscriptions", d.secret, nil); list["pushReady"] != false {
		t.Fatalf("pushReady should be false, got %v", list)
	}

	// Reinstall: the app still has its device secret in the Keychain and sends a new token.
	h.sender.result = nil
	if code, _ := h.do("PUT", "/v1/devices/"+d.id, d.secret, map[string]string{"token": macToken, "environment": "production"}); code != http.StatusNoContent {
		t.Fatalf("update: %d", code)
	}
	h.sender.take()
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusOK {
		t.Fatalf("after re-register: %d", code)
	}
	if p := h.sender.take(); len(p) != 1 || p[0].Token != macToken {
		t.Fatalf("pushes %+v", p)
	}
}

func TestTransientFailureAsksForRetry(t *testing.T) {
	h := newHarness(t)
	phone := h.register(phoneToken, "production")
	mac := h.register(macToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+phone.id+"/subscriptions", phone.secret, map[string]any{})
	h.do("POST", "/v1/devices/"+mac.id+"/subscriptions", mac.secret, map[string]any{"joinToken": sub["joinToken"]})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")

	// APNs is briefly unavailable for the Mac only.
	h.sender.result = func(p apns.Push) apns.Result {
		if p.Token == macToken {
			return apns.Result{Outcome: apns.Retry, Status: 503}
		}
		return apns.Result{Outcome: apns.Delivered, Status: 200}
	}
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusBadGateway {
		t.Fatalf("want 502 so Alertmanager retries, got %d", code)
	}
	if p := h.sender.take(); len(p) != 2 {
		t.Fatalf("first attempt pushes %d", len(p))
	}

	// Alertmanager's retry only goes to the Mac; the phone does not ring a second time.
	h.sender.result = nil
	if code, out := h.do("POST", path, "", firingCritical); code != http.StatusOK || out["delivered"] != float64(2) {
		t.Fatalf("retry: %d %v", code, out)
	}
	if p := h.sender.take(); len(p) != 1 || p[0].Token != macToken {
		t.Fatalf("retry pushes %+v", p)
	}

	// A later repeat of the same alert, after a successful delivery, reaches both again.
	h.do("POST", path, "", firingCritical)
	if p := h.sender.take(); len(p) != 2 {
		t.Fatalf("repeat pushes %d", len(p))
	}
}

func TestSubscriptionCapMessage(t *testing.T) {
	h := newHarness(t)
	rec := httptest.NewRecorder()
	h.srv.writeSubscribeError(rec, store.ErrLimit)
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusForbidden || out["error"] != msgTooManyServers {
		t.Fatalf("got %d %v", rec.Code, out)
	}
}

func TestClientIPGroupsIPv6Networks(t *testing.T) {
	s := New(Options{TrustProxy: true})
	cases := map[string]string{
		"203.0.113.9":                  "203.0.113.9",
		"::ffff:203.0.113.9":           "203.0.113.9",
		"2001:db8:1:2:aaaa::1":         "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb:cccc::ffff": "2001:db8:1:2::/64",
	}
	for in, want := range cases {
		req := httptest.NewRequest("POST", "/v1/devices", nil)
		req.Header.Set("X-Real-IP", in)
		if got := s.clientIP(req); got != want {
			t.Errorf("clientIP(%s) = %s, want %s", in, got, want)
		}
	}
	req := httptest.NewRequest("POST", "/v1/devices", nil)
	req.RemoteAddr = "[2001:db8::5]:443"
	if got := New(Options{}).clientIP(req); got != "2001:db8::/64" {
		t.Errorf("remote addr key %s", got)
	}
}

func TestEnvironmentLearnedFromAPNs(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")
	h.sender.result = func(apns.Push) apns.Result { return apns.Result{Outcome: apns.Delivered, Env: "development"} }
	h.do("POST", path, "", firingCritical)
	h.sender.result = nil
	h.sender.take()
	h.do("POST", path, "", firingCritical)
	if p := h.sender.take(); len(p) != 1 || p[0].Env != "development" {
		t.Fatalf("env not remembered: %+v", p)
	}
}

func TestTestPush(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{"ref": "S", "label": "Prod"})

	code, _ := h.do("POST", "/v1/devices/"+d.id+"/test", d.secret, map[string]any{"hookId": sub["hookId"], "critical": true})
	if code != http.StatusOK {
		t.Fatalf("test: %d", code)
	}
	p := h.sender.take()[0]
	m := payloadOf(t, p)
	aps := m["aps"].(map[string]any)
	if aps["interruption-level"] != "critical" || aps["alert"].(map[string]any)["subtitle"] != "Prod" || m["serverID"] != "S" {
		t.Fatalf("test payload %v", m)
	}

	for i := 0; i < 5; i++ {
		code, _ = h.do("POST", "/v1/devices/"+d.id+"/test", d.secret, map[string]any{})
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("test pushes should be rate limited, got %d", code)
	}
}

func TestUnsubscribeStopsPushesUntilRejoined(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")
	if code, _ := h.do("DELETE", "/v1/devices/"+d.id+"/subscriptions/"+sub["hookId"].(string), d.secret, nil); code != http.StatusNoContent {
		t.Fatalf("unsubscribe: %d", code)
	}
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusGone {
		t.Fatalf("webhook after unsubscribe: %d", code)
	}
	// Turning notifications back on joins the same webhook, so Alertmanager needs no change.
	if code, _ := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret,
		map[string]any{"joinToken": sub["joinToken"]}); code != http.StatusOK {
		t.Fatalf("rejoin: %d", code)
	}
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusOK {
		t.Fatalf("webhook after rejoin: %d", code)
	}
	if code, _ := h.do("DELETE", "/v1/devices/"+d.id, d.secret, nil); code != http.StatusNoContent {
		t.Fatalf("delete device: %d", code)
	}
	if code, _ := h.do("GET", "/v1/devices/"+d.id+"/subscriptions", d.secret, nil); code != http.StatusUnauthorized {
		t.Fatalf("deleted device still works: %d", code)
	}
}

func TestRegistrationRateLimit(t *testing.T) {
	h := newHarness(t)
	var code int
	for i := 0; i < 12; i++ {
		code, _ = h.do("POST", "/v1/devices", "", map[string]string{"token": phoneToken})
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", code)
	}
}

func TestPayloadStaysUnder4KB(t *testing.T) {
	var names []string
	for i := 0; i < alerts.PushNames; i++ {
		names = append(names, fmt.Sprintf("%02d%s", i, strings.Repeat("x", 98)))
	}
	n := alerts.Notification{Status: alerts.Firing, Title: strings.Repeat("T", 500), Body: strings.Repeat("😀", 5000), Count: 1, Names: names}
	p := BuildPayload(n, store.Subscription{HookID: "h", Ref: "r", Label: "L"}, false)
	if len(p) > maxPayload {
		t.Fatalf("payload %d bytes", len(p))
	}
	var m map[string]any
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatal(err)
	}
	body := m["aps"].(map[string]any)["alert"].(map[string]any)["body"].(string)
	if !strings.HasSuffix(body, "…") {
		t.Fatal("clipped body should end with an ellipsis")
	}
	// The body is cut no more than needed, and the names stay.
	if len(p) < maxPayload-8 {
		t.Fatalf("payload %d bytes, body cut too far", len(p))
	}
	if got := m["girafana"].(map[string]any)["alerts"].([]any); len(got) != alerts.PushNames {
		t.Fatalf("names %d", len(got))
	}
}

func TestPayloadKeepsNamesWhenItCan(t *testing.T) {
	var names []string
	for i := 0; i < 30; i++ {
		names = append(names, fmt.Sprintf("Alert%02d%s", i, strings.Repeat("x", 150)))
	}
	n := alerts.Notification{Status: alerts.Firing, Title: "30 Alerts Firing", Body: strings.Repeat("b", 800), Count: 30, Names: names}
	p := BuildPayload(n, store.Subscription{HookID: "h", Label: "L"}, false)
	if len(p) > maxPayload {
		t.Fatalf("payload %d bytes", len(p))
	}
	var m map[string]any
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatal(err)
	}
	got, _ := m["girafana"].(map[string]any)["alerts"].([]any)
	if len(got) == 0 || len(got) > alerts.PushNames {
		t.Fatalf("names %d", len(got))
	}
	if first := got[0].(string); len([]rune(first)) > alerts.PushNameLength || !strings.HasPrefix(first, "Alert00") {
		t.Fatalf("first name %q", first)
	}

	// Few short names fit next to a full body.
	n = alerts.Notification{Status: alerts.Firing, Title: "t", Body: "short", Count: 2, Names: []string{"A", "B<&>"}}
	p = BuildPayload(n, store.Subscription{HookID: "h"}, false)
	if !strings.Contains(string(p), `"alerts":["A","B<&>"]`) {
		t.Fatalf("payload %s", p)
	}
}

func TestPayloadSaysWhenItWasSent(t *testing.T) {
	defer func(old func() time.Time) { now = old }(now)
	now = func() time.Time { return time.Unix(1764800000, 0) }
	n := alerts.Notification{Status: alerts.Firing, Title: "t", Body: "b", Count: 1}
	var m map[string]any
	if err := json.Unmarshal(BuildPayload(n, store.Subscription{HookID: "h"}, false), &m); err != nil {
		t.Fatal(err)
	}
	if sent := m["girafana"].(map[string]any)["t"]; sent != float64(1764800000) {
		t.Fatalf("t = %v", sent)
	}
}

func TestSealedPayloadIsQuietUntilOpened(t *testing.T) {
	env := seal.Envelope{Status: alerts.Firing, Critical: true, Sealed: "x"}
	for _, c := range []struct {
		env      seal.Envelope
		critical bool
		level    string
	}{
		{env, true, "critical"},
		{env, false, "time-sensitive"},
		{seal.Envelope{Status: alerts.Resolved, Sealed: "x"}, true, "passive"},
	} {
		var m map[string]any
		if err := json.Unmarshal(BuildSealedPayload(c.env, store.Subscription{HookID: "h"}, c.critical), &m); err != nil {
			t.Fatal(err)
		}
		aps := m["aps"].(map[string]any)
		if aps["interruption-level"] != "passive" || aps["sound"] != nil || aps["mutable-content"] != float64(1) {
			t.Fatalf("%s: aps = %v", c.level, aps)
		}
		if got := m["girafana"].(map[string]any)["level"]; got != c.level {
			t.Fatalf("level = %v, want %s", got, c.level)
		}
	}
}

func TestWebhookSurvivesLostRelayData(t *testing.T) {
	before := newHarness(t)
	d := before.register(phoneToken, "production")
	_, sub := before.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{"ref": "server"})
	url := sub["webhookURL"].(string)
	path := strings.TrimPrefix(url, "https://relay.test")

	// A relay with none of that data: the app registers again, then restores its webhook from
	// the URL and join token it kept.
	h := newHarness(t)
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusNotFound {
		t.Fatalf("webhook before restore: %d", code)
	}
	again := h.register(phoneToken, "production")
	token := url[strings.LastIndex(url, "/")+1:]
	code, out := h.do("POST", "/v1/devices/"+again.id+"/subscriptions", again.secret,
		map[string]any{"ref": "server", "joinToken": sub["joinToken"], "webhookToken": token})
	if code != http.StatusOK || out["hookId"] != sub["hookId"] {
		t.Fatalf("restore: %d %v", code, out)
	}
	if code, _ := h.do("POST", path, "", firingCritical); code != http.StatusOK {
		t.Fatalf("webhook after restore: %d", code)
	}
	if n := len(h.sender.take()); n != 1 {
		t.Fatalf("pushes after restore: %d", n)
	}
}
