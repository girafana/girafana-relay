package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"girafana-relay/internal/apns"
)

// post sends a raw body with headers, the way curl or an ntfy client does.
func (h *harness) post(path, body string, headers map[string]string) (int, map[string]any) {
	h.t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.1:1234"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// messageHook makes a webhook on one phone, with Critical Alerts on and resolved pushes off, and
// returns its path.
func messageHook(h *harness) string {
	h.t.Helper()
	d := h.register(phoneToken, "production")
	code, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret,
		map[string]any{"ref": "SERVER-UUID", "label": "Ops", "critical": true, "resolved": false})
	if code != http.StatusCreated {
		h.t.Fatalf("subscribe: %d %v", code, sub)
	}
	return strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")
}

func onePush(h *harness) (apns.Push, map[string]any, map[string]any, map[string]any) {
	h.t.Helper()
	pushes := h.sender.take()
	if len(pushes) != 1 {
		h.t.Fatalf("pushes %d", len(pushes))
	}
	m := payloadOf(h.t, pushes[0])
	aps := m["aps"].(map[string]any)
	return pushes[0], aps, aps["alert"].(map[string]any), m["girafana"].(map[string]any)
}

// Keekaboo's sendNtfy posts like this: an RFC 2047 title, a priority word and an ntfy tag, with
// the URL built as NTFY_SERVER + "/" + NTFY_TOPIC.
func TestNtfyStyleTextMessage(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)

	code, out := h.post(path, "Worker is stuck since 04:00.\n\n(delta, 2026-12-13 05:00 UTC)", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Title":        "=?UTF-8?B?" + "V29ya2VyIGjDoW5ndA==" + "?=", // "Worker hángt"
		"Priority":     "high",
		"Tags":         "warning",
	})
	if code != http.StatusOK || out["delivered"] != float64(1) {
		t.Fatalf("message: %d %v", code, out)
	}
	p, aps, alert, info := onePush(h)
	if alert["title"] != "Worker hángt" || alert["subtitle"] != "Ops" || !strings.HasPrefix(alert["body"].(string), "Worker is stuck") {
		t.Errorf("alert %v", alert)
	}
	if aps["interruption-level"] != "time-sensitive" || aps["sound"] != "default" || p.Priority != 10 {
		t.Errorf("high priority: aps %v, apns priority %d", aps, p.Priority)
	}
	if info["kind"] != "message" || info["status"] != "firing" || info["priority"] != float64(4) {
		t.Errorf("girafana %v", info)
	}
	if _, has := info["alerts"]; has {
		t.Error("a message names no alerts")
	}
}

func TestMessagePriorities(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)

	cases := []struct {
		prio, level string
		apnsPrio    int
		sound       bool
	}{
		{"urgent", "critical", 10, true},
		{"5", "critical", 10, true},
		{"4", "time-sensitive", 10, true},
		{"", "active", 10, true},
		{"default", "active", 10, true},
		{"low", "passive", 5, false},
		{"1", "passive", 5, false},
	}
	for _, c := range cases {
		headers := map[string]string{}
		if c.prio != "" {
			headers["X-Priority"] = c.prio
		}
		if code, out := h.post(path, "disk full "+c.prio, headers); code != http.StatusOK {
			t.Fatalf("priority %q: %d %v", c.prio, code, out)
		}
		p, aps, _, _ := onePush(h)
		_, hasSound := aps["sound"]
		if aps["interruption-level"] != c.level || p.Priority != c.apnsPrio || hasSound != c.sound {
			t.Errorf("priority %q: level %v, apns %d, sound %v", c.prio, aps["interruption-level"], p.Priority, aps["sound"])
		}
	}

	if code, out := h.post(path, "x", map[string]string{"Priority": "loud"}); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "priority") {
		t.Errorf("bad priority: %d %v", code, out)
	}
}

// Priority 5 is a Critical Alert only on a device that turned Critical Alerts on.
func TestUrgentMessageWithoutCriticalAlerts(t *testing.T) {
	h := newHarness(t)
	d := h.register(phoneToken, "production")
	_, sub := h.do("POST", "/v1/devices/"+d.id+"/subscriptions", d.secret, map[string]any{})
	path := strings.TrimPrefix(sub["webhookURL"].(string), "https://relay.test")
	if code, _ := h.post(path, "down", map[string]string{"Priority": "5"}); code != http.StatusOK {
		t.Fatalf("message: %d", code)
	}
	_, aps, _, _ := onePush(h)
	if aps["interruption-level"] != "time-sensitive" {
		t.Errorf("level %v", aps["interruption-level"])
	}
}

func TestMessageFromQueryAndHeaderOnly(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)

	// No body: the text comes from a header, the title from the query.
	if code, out := h.post(path+"?title=Backup&click=https://example.com/runs/7", "", map[string]string{"X-Message": "Backup done"}); code != http.StatusOK {
		t.Fatalf("query message: %d %v", code, out)
	}
	_, _, alert, info := onePush(h)
	if alert["title"] != "Backup" || alert["body"] != "Backup done" || info["click"] != "https://example.com/runs/7" {
		t.Errorf("alert %v info %v", alert, info)
	}

	// A title alone is enough; a body alone gives a push without a title.
	if code, _ := h.post(path, "", map[string]string{"Title": "Ping"}); code != http.StatusOK {
		t.Fatalf("title only: %d", code)
	}
	if _, _, alert, _ = onePush(h); alert["title"] != "Ping" {
		t.Errorf("title only %v", alert)
	}
	if code, _ := h.post(path, "just text", nil); code != http.StatusOK {
		t.Fatalf("text only: %d", code)
	}
	if _, _, alert, _ = onePush(h); alert["body"] != "just text" {
		t.Errorf("text only %v", alert)
	} else if _, has := alert["title"]; has {
		t.Errorf("empty title sent: %v", alert)
	}

	// Only web links are passed on.
	if code, _ := h.post(path, "x", map[string]string{"Click": "javascript:alert(1)"}); code != http.StatusOK {
		t.Fatalf("bad click: %d", code)
	}
	if _, _, _, info = onePush(h); info["click"] != nil {
		t.Errorf("click %v", info["click"])
	}
}

func TestMessageInNtfyJSONForm(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)
	body := `{"topic":"ignored","message":"Deploy finished","title":"Release 1.4","priority":4,"tags":["tada"],"click":"https://example.com"}`
	if code, out := h.post(path, body, map[string]string{"Content-Type": "application/json"}); code != http.StatusOK {
		t.Fatalf("json message: %d %v", code, out)
	}
	_, aps, alert, info := onePush(h)
	if alert["title"] != "Release 1.4" || alert["body"] != "Deploy finished" || aps["interruption-level"] != "time-sensitive" || info["click"] != "https://example.com" {
		t.Errorf("aps %v info %v", aps, info)
	}

	if code, _ := h.post(path, `{"message":"x","priority":"high"}`, nil); code != http.StatusOK {
		t.Fatalf("priority word in json: %d", code)
	}
	if _, aps, _, _ = onePush(h); aps["interruption-level"] != "time-sensitive" {
		t.Errorf("level %v", aps["interruption-level"])
	}
}

// Messages are always "firing", so a device that turned resolved pushes off still gets them; and
// alerts keep working as before next to them.
func TestAlertsStillAlertsNextToMessages(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)

	if code, _ := h.post(path, firingCritical, map[string]string{"Content-Type": "application/json"}); code != http.StatusOK {
		t.Fatalf("alert: %d", code)
	}
	_, _, alert, info := onePush(h)
	if alert["title"] != "Critical Alert: DiskFull" || info["kind"] != nil {
		t.Errorf("alert %v info %v", alert, info)
	}

	// Grafana's payload has a "message" and a "title" of its own, always with "alerts".
	grafana := `{"receiver":"g","status":"firing","title":"[FIRING:1] CPU","message":"long text","alerts":[{"status":"firing","labels":{"alertname":"CPU"}}]}`
	if code, _ := h.post(path, grafana, nil); code != http.StatusOK {
		t.Fatalf("grafana: %d", code)
	}
	if _, _, alert, _ = onePush(h); alert["title"] != "Alert Firing: CPU" {
		t.Errorf("grafana alert %v", alert)
	}

	// An alert payload without alerts sends nothing, as before.
	if code, out := h.post(path, `{"version":"4","alerts":[]}`, nil); code != http.StatusOK || out["delivered"] != float64(0) {
		t.Errorf("empty alerts: %d %v", code, out)
	}
	if code, out := h.post(path, `{"receiver":"x"}`, map[string]string{"Content-Type": "application/json"}); code != http.StatusOK || out["delivered"] != float64(0) {
		t.Errorf("no alerts key: %d %v", code, out)
	}
	if n := len(h.sender.take()); n != 0 {
		t.Errorf("pushes %d", n)
	}

	// Text that only looks like JSON, sent without saying it is JSON, is shown as it is.
	if code, _ := h.post(path, `{"status":"ok"}`, map[string]string{"Title": "Probe"}); code != http.StatusOK {
		t.Fatalf("json-looking text: %d", code)
	}
	if _, _, alert, _ = onePush(h); alert["body"] != `{"status":"ok"}` {
		t.Errorf("json-looking text %v", alert)
	}
}

func TestMessageErrors(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)

	if code, _ := h.post(path, "", nil); code != http.StatusBadRequest {
		t.Errorf("empty: %d", code)
	}
	if code, _ := h.post(path, "{not json", map[string]string{"Content-Type": "application/json"}); code != http.StatusBadRequest {
		t.Errorf("broken json declared as json: %d", code)
	}
	if code, _ := h.post(path, "\xff\xfe\x00binary", nil); code != http.StatusBadRequest {
		t.Errorf("binary: %d", code)
	}
	if n := len(h.sender.take()); n != 0 {
		t.Errorf("pushes %d", n)
	}
}

// The same message again replaces the earlier notification; another one stacks.
func TestRepeatedMessageCollapses(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)
	h.post(path, "delta unreachable", map[string]string{"Title": "Status"})
	h.post(path, "delta unreachable", map[string]string{"Title": "Status"})
	h.post(path, "delta back", map[string]string{"Title": "Status"})
	pushes := h.sender.take()
	if len(pushes) != 3 {
		t.Fatalf("pushes %d", len(pushes))
	}
	if pushes[0].CollapseID != pushes[1].CollapseID || pushes[1].CollapseID == pushes[2].CollapseID {
		t.Errorf("collapse ids %s %s %s", pushes[0].CollapseID, pushes[1].CollapseID, pushes[2].CollapseID)
	}
}

// A webhook locked to sealed alerts takes no plain messages either.
func TestSealedWebhookRefusesMessages(t *testing.T) {
	h := newHarness(t)
	path := messageHook(h)
	hook, _, err := h.srv.store.HookByToken(strings.TrimPrefix(path, "/v1/webhook/"))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.store.MarkSealed(hook.ID); err != nil {
		t.Fatal(err)
	}
	if code, out := h.post(path, "hello", nil); code != http.StatusForbidden || out["error"] != msgSealedOnly {
		t.Errorf("sealed: %d %v", code, out)
	}
	if n := len(h.sender.take()); n != 0 {
		t.Errorf("pushes %d", n)
	}
}
