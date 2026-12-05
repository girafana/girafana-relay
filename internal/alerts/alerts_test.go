package alerts

import (
	"encoding/json"
	"strings"
	"testing"
)

func alert(status, name, severity string, annotations map[string]string) Alert {
	labels := map[string]string{"alertname": name, "instance": "node1:9100"}
	if severity != "" {
		labels["severity"] = severity
	}
	return Alert{Status: status, Labels: labels, Annotations: annotations, Fingerprint: name + severity}
}

func TestSingleFiringCritical(t *testing.T) {
	n, ok := Summarize(Webhook{
		Status:   "firing",
		GroupKey: "{}:{alertname=\"DiskFull\"}",
		Alerts:   []Alert{alert("firing", "DiskFull", "critical", map[string]string{"summary": "Disk / is 97% full"})},
	})
	if !ok {
		t.Fatal("expected a notification")
	}
	if n.Status != Firing || !n.Critical || n.Count != 1 {
		t.Fatalf("got %+v", n)
	}
	if n.Title != "Critical Alert: DiskFull" || n.Body != "Disk / is 97% full" {
		t.Fatalf("got title %q body %q", n.Title, n.Body)
	}
	if n.GroupKey != "{}:{alertname=\"DiskFull\"}" {
		t.Fatalf("group key %q", n.GroupKey)
	}
}

func TestWarningIsNotCritical(t *testing.T) {
	for _, sev := range []string{"warning", "error", "high", "info", ""} {
		n, _ := Summarize(Webhook{Alerts: []Alert{alert("firing", "HighCPU", sev, nil)}})
		if n.Critical {
			t.Errorf("severity %q should not be critical", sev)
		}
		if n.Title != "Alert Firing: HighCPU" {
			t.Errorf("title %q", n.Title)
		}
	}
	for _, sev := range []string{"critical", "CRITICAL", "page", "P1", "sev1", "emergency"} {
		if !IsCritical(alert("firing", "x", sev, nil)) {
			t.Errorf("severity %q should be critical", sev)
		}
	}
}

func TestBodyFallsBackToLabels(t *testing.T) {
	n, _ := Summarize(Webhook{Alerts: []Alert{{
		Status: "firing",
		Labels: map[string]string{"alertname": "NodeDown", "instance": "node1:9100", "job": "node", "pod": "x"},
	}}})
	if n.Body != "instance=node1:9100, job=node" {
		t.Fatalf("body %q", n.Body)
	}
}

func TestMultipleFiring(t *testing.T) {
	n, _ := Summarize(Webhook{
		Status:          "firing",
		TruncatedAlerts: 2,
		Alerts: []Alert{
			alert("firing", "HighCPU", "warning", nil),
			alert("firing", "HighCPU", "warning", nil),
			alert("firing", "DiskFull", "critical", nil),
			alert("resolved", "NodeDown", "critical", nil),
		},
	})
	if n.Count != 5 {
		t.Fatalf("count %d", n.Count)
	}
	if n.Title != "5 Alerts Firing, 1 Critical" {
		t.Fatalf("title %q", n.Title)
	}
	if n.Body != "HighCPU ×2, DiskFull, and 2 more" {
		t.Fatalf("body %q", n.Body)
	}
	if !n.Critical {
		t.Fatal("expected critical")
	}
	if strings.Join(n.Names, ",") != "HighCPU,DiskFull" {
		t.Fatalf("names %v", n.Names)
	}
}

func TestResolved(t *testing.T) {
	n, _ := Summarize(Webhook{Status: "resolved", Alerts: []Alert{
		alert("resolved", "DiskFull", "critical", map[string]string{"summary": "Disk / is 97% full"}),
	}})
	if n.Status != Resolved || n.Critical {
		t.Fatalf("got %+v", n)
	}
	if n.Title != "Alert Resolved: DiskFull" {
		t.Fatalf("title %q", n.Title)
	}

	n, _ = Summarize(Webhook{Status: "resolved", Alerts: []Alert{
		alert("resolved", "A", "", nil), alert("resolved", "B", "", nil),
	}})
	if n.Title != "2 Alerts Resolved" || n.Body != "A and B" {
		t.Fatalf("got %q / %q", n.Title, n.Body)
	}
	if strings.Join(n.Names, ",") != "A,B" {
		t.Fatalf("names %v", n.Names)
	}
}

func TestAllCritical(t *testing.T) {
	n, _ := Summarize(Webhook{Alerts: []Alert{
		alert("firing", "DiskFull", "critical", nil), alert("firing", "NodeDown", "page", nil),
	}})
	if n.Title != "2 Critical Alerts Firing" || n.Body != "DiskFull and NodeDown" {
		t.Fatalf("got %q / %q", n.Title, n.Body)
	}
	n, _ = Summarize(Webhook{Alerts: []Alert{{Status: "firing", Labels: map[string]string{"instance": "x"}}}})
	if n.Title != "Alert Firing: Unnamed Alert" {
		t.Fatalf("title %q", n.Title)
	}
}

func TestEmpty(t *testing.T) {
	if _, ok := Summarize(Webhook{}); ok {
		t.Fatal("empty webhook should not notify")
	}
}

func TestManyNamesAreCapped(t *testing.T) {
	var list []Alert
	for _, name := range []string{"A", "B", "C", "D", "E", "F"} {
		list = append(list, alert("firing", name, "", nil))
	}
	n, _ := Summarize(Webhook{Alerts: list})
	if n.Body != "A, B, C, D, and 2 more" {
		t.Fatalf("body %q", n.Body)
	}
}

// A payload as Grafana's webhook contact point sends it, including its test button.
func TestGrafanaPayload(t *testing.T) {
	raw := `{
	  "receiver": "girafana", "status": "firing", "orgId": 1,
	  "alerts": [{
	    "status": "firing",
	    "labels": {"alertname": "TestAlert", "instance": "Grafana"},
	    "annotations": {"summary": "Notification test"},
	    "startsAt": "2026-12-03T10:00:00Z", "endsAt": "0001-01-01T00:00:00Z",
	    "generatorURL": "", "fingerprint": "57c6d9296de2ad39",
	    "silenceURL": "https://grafana.example/alerting/silence/new", "dashboardURL": "", "panelURL": "",
	    "values": null, "valueString": "[ metric='foo' labels={instance=bar} value=10 ]"
	  }],
	  "groupLabels": {}, "commonLabels": {"alertname": "TestAlert", "instance": "Grafana"},
	  "commonAnnotations": {"summary": "Notification test"}, "externalURL": "https://grafana.example/",
	  "version": "1", "groupKey": "{alertname=\"TestAlert\", instance=\"Grafana\"}2026-12-03 10:00:00 +0000 UTC",
	  "truncatedAlerts": 0, "title": "[FIRING:1]  (TestAlert Grafana)", "state": "alerting",
	  "message": "**Firing**\n\nValue: [no value]"
	}`
	var w Webhook
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatal(err)
	}
	n, ok := Summarize(w)
	if !ok || n.Title != "Alert Firing: TestAlert" || n.Body != "Notification test" {
		t.Fatalf("got %+v", n)
	}
	if !strings.Contains(n.GroupKey, "TestAlert") {
		t.Fatalf("group key %q", n.GroupKey)
	}
}
