// Package alerts reads Alertmanager and Grafana webhook payloads and turns one into the text of
// a single notification. Alertmanager already groups related alerts into one webhook call, so
// one call becomes one push.
package alerts

import (
	"fmt"
	"sort"
	"strings"
)

// Webhook is the Alertmanager webhook payload (version 4). Grafana's webhook contact point sends
// the same shape with a few extra fields, which are ignored.
type Webhook struct {
	Version           string            `json:"version"`
	GroupKey          string            `json:"groupKey"`
	TruncatedAlerts   int               `json:"truncatedAlerts"`
	Status            string            `json:"status"`
	Receiver          string            `json:"receiver"`
	GroupLabels       map[string]string `json:"groupLabels"`
	CommonLabels      map[string]string `json:"commonLabels"`
	CommonAnnotations map[string]string `json:"commonAnnotations"`
	ExternalURL       string            `json:"externalURL"`
	Alerts            []Alert           `json:"alerts"`
}

// Alert is one alert inside a webhook.
type Alert struct {
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	Fingerprint  string            `json:"fingerprint"`
	GeneratorURL string            `json:"generatorURL"`
}

// Status of a notification.
const (
	Firing   = "firing"
	Resolved = "resolved"
)

// Notification is what one webhook call turns into.
type Notification struct {
	Status string // Firing or Resolved
	Title  string
	Body   string
	// Critical is true when a firing alert carries a paging severity (see IsCritical). Whether
	// it becomes an iOS Critical Alert also depends on the device's setting.
	Critical bool
	Count    int
	// GroupKey identifies the alert group, so a later push for the same group replaces this one.
	GroupKey string
	// Names are the distinct alert names this notification is about, in order. The app uses them
	// to skip alerts it already showed from a push when its own background check finds them.
	Names []string

	// Message is true for a plain message sent the way ntfy takes one, not an alert (see
	// TextMessage). Priority (1 to 5) and Click are set only for such a message.
	Message  bool
	Priority int
	Click    string
}

// criticalSeverities are the severity label values that may page through Do Not Disturb. Kept
// deliberately short: a Critical Alert ignores the mute switch, so "warning", "error" or "high"
// do not qualify.
var criticalSeverities = map[string]bool{
	"critical":  true,
	"crit":      true,
	"page":      true,
	"p1":        true,
	"sev1":      true,
	"emergency": true,
}

// IsCritical reports whether an alert's severity label asks for paging.
func IsCritical(a Alert) bool {
	return criticalSeverities[strings.ToLower(strings.TrimSpace(a.Labels["severity"]))]
}

// Summarize builds the notification for a webhook. ok is false when the payload has no alerts.
func Summarize(w Webhook) (n Notification, ok bool) {
	var firing, resolved []Alert
	for _, a := range w.Alerts {
		if strings.EqualFold(a.Status, Resolved) {
			resolved = append(resolved, a)
		} else {
			firing = append(firing, a)
		}
	}

	n.GroupKey = w.GroupKey
	if n.GroupKey == "" {
		n.GroupKey = fingerprintKey(w.Alerts)
	}

	switch {
	case len(firing) > 0:
		n.Status = Firing
		n.Count = len(firing)
		if strings.EqualFold(w.Status, Firing) {
			n.Count += w.TruncatedAlerts
		}
		critical := 0
		for _, a := range firing {
			if IsCritical(a) {
				critical++
			}
		}
		n.Critical = critical > 0
		n.Names = names(firing)
		if n.Count == 1 {
			a := firing[0]
			if n.Critical {
				n.Title = "Critical Alert: " + name(a)
			} else {
				n.Title = "Alert Firing: " + name(a)
			}
			n.Body = describe(a)
		} else {
			switch {
			case critical == 0:
				n.Title = fmt.Sprintf("%d Alerts Firing", n.Count)
			case critical >= n.Count:
				n.Title = fmt.Sprintf("%d Critical Alerts Firing", n.Count)
			default:
				n.Title = fmt.Sprintf("%d Alerts Firing, %d Critical", n.Count, critical)
			}
			n.Body = nameList(firing, n.Count)
		}
	case len(resolved) > 0:
		n.Status = Resolved
		n.Count = len(resolved)
		n.Names = names(resolved)
		if n.Count == 1 {
			n.Title = "Alert Resolved: " + name(resolved[0])
			n.Body = describe(resolved[0])
		} else {
			n.Title = fmt.Sprintf("%d Alerts Resolved", n.Count)
			n.Body = nameList(resolved, n.Count)
		}
	default:
		return Notification{}, false
	}
	return n, true
}

func name(a Alert) string {
	if v := strings.TrimSpace(a.Labels["alertname"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(a.Annotations["summary"]); v != "" {
		return v
	}
	return "Unnamed Alert"
}

func names(alerts []Alert) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range alerts {
		n := name(a)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// describe picks the most useful line about one alert: its summary, its description, or the
// labels that say where it fires.
func describe(a Alert) string {
	for _, key := range []string{"summary", "description", "message"} {
		if v := strings.TrimSpace(a.Annotations[key]); v != "" && v != name(a) {
			return v
		}
	}
	var parts []string
	for _, key := range []string{"instance", "job", "service", "namespace", "pod", "host", "cluster"} {
		if v := strings.TrimSpace(a.Labels[key]); v != "" {
			parts = append(parts, key+"="+v)
			if len(parts) == 2 {
				break
			}
		}
	}
	return strings.Join(parts, ", ")
}

// nameList lists alert names in order, with ×n for repeats, at most four names:
// "A and B", "A, B, and C", "A, B, and 3 more".
func nameList(alerts []Alert, total int) string {
	const maxNames = 4
	counts := map[string]int{}
	var order []string
	for _, a := range alerts {
		n := name(a)
		if counts[n] == 0 {
			order = append(order, n)
		}
		counts[n]++
	}
	var parts []string
	shown := 0
	for _, n := range order {
		if len(parts) == maxNames {
			break
		}
		if counts[n] > 1 {
			parts = append(parts, fmt.Sprintf("%s ×%d", n, counts[n]))
		} else {
			parts = append(parts, n)
		}
		shown += counts[n]
	}
	if rest := total - shown; rest > 0 {
		parts = append(parts, fmt.Sprintf("%d more", rest))
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1]
	}
}

func fingerprintKey(alerts []Alert) string {
	var fps []string
	for _, a := range alerts {
		fp := a.Fingerprint
		if fp == "" {
			fp = name(a)
		}
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	return strings.Join(fps, ",")
}
