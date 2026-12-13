package alerts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Priorities of a message, as ntfy numbers them. An alert from Alertmanager or Grafana has none (0).
const (
	PriorityMin     = 1
	PriorityLow     = 2
	PriorityDefault = 3
	PriorityHigh    = 4
	PriorityMax     = 5
)

// maxClick bounds a click URL. A longer one is dropped: a cut URL would open the wrong page.
const maxClick = 512

// ErrMessage is returned for a message the relay can't turn into a push. Its text is meant for
// the sender's log.
var ErrMessage = errors.New("invalid message")

func messageError(text string) error { return &msgError{text} }

type msgError struct{ text string }

func (e *msgError) Error() string        { return e.text }
func (e *msgError) Is(target error) bool { return target == ErrMessage }

// MessageJSON is ntfy's JSON form of a message. Fields ntfy has that a push can't show (tags,
// attachments, actions, delays, e-mail) are ignored.
type MessageJSON struct {
	Message  string          `json:"message"`
	Title    string          `json:"title"`
	Priority json.RawMessage `json:"priority"`
	Click    string          `json:"click"`
}

// TextMessage reads a message sent the way ntfy takes one: the body is the text, and headers or
// query parameters carry the title, priority and click URL. Header values may be RFC 2047
// encoded, which is how ntfy clients send letters outside Latin-1.
func TextMessage(h http.Header, q url.Values, body []byte) (Notification, error) {
	if !utf8.Valid(body) {
		return Notification{}, messageError("request body must be valid UTF-8 text; attachments are not supported")
	}
	text := string(body)
	if strings.TrimSpace(text) == "" {
		text = param(h, q, []string{"X-Message", "Message", "M"}, []string{"message", "msg", "m"})
	}
	prio, err := ParsePriority(param(h, q, []string{"X-Priority", "Priority", "Prio", "P"}, []string{"priority", "prio", "p"}))
	if err != nil {
		return Notification{}, err
	}
	return message(
		param(h, q, []string{"X-Title", "Title", "Ti", "T"}, []string{"title", "ti", "t"}),
		text,
		prio,
		param(h, q, []string{"X-Click", "Click"}, []string{"click"}),
	)
}

// JSONMessage reads ntfy's JSON form of a message.
func JSONMessage(m MessageJSON) (Notification, error) {
	raw := strings.TrimSpace(string(m.Priority))
	var prio string
	if raw != "" && raw != "null" {
		if err := json.Unmarshal(m.Priority, &prio); err != nil {
			prio = raw // a number
		}
	}
	p, err := ParsePriority(prio)
	if err != nil {
		return Notification{}, err
	}
	return message(m.Title, m.Message, p, m.Click)
}

func message(title, body string, prio int, click string) (Notification, error) {
	title = strings.TrimSpace(title)
	body = strings.TrimSpace(body)
	if title == "" && body == "" {
		return Notification{}, messageError("message is empty: send the text in the request body or a Message header")
	}
	click = strings.TrimSpace(click)
	if u, err := url.Parse(click); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(click) > maxClick {
		click = ""
	}
	n := Notification{
		Status:   Firing,
		Title:    title,
		Body:     body,
		Critical: prio == PriorityMax,
		Count:    1,
		Message:  true,
		Priority: prio,
		Click:    click,
	}
	// The same message again replaces the earlier notification instead of stacking under it.
	sum := sha256.Sum256([]byte(strings.Join([]string{title, body, strconv.Itoa(prio), click}, "\x00")))
	n.GroupKey = "message:" + hex.EncodeToString(sum[:16])
	return n, nil
}

// ParsePriority reads a priority the way ntfy does: 1 to 5, or min, low, default, high, max or
// urgent. Empty means default.
func ParsePriority(v string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return PriorityDefault, nil
	case "1", "min":
		return PriorityMin, nil
	case "2", "low":
		return PriorityLow, nil
	case "3", "default":
		return PriorityDefault, nil
	case "4", "high":
		return PriorityHigh, nil
	case "5", "max", "urgent":
		return PriorityMax, nil
	}
	return 0, messageError("priority must be 1 to 5, or one of min, low, default, high, max, urgent")
}

// param is the first header, then query parameter, of the given names that has a value.
func param(h http.Header, q url.Values, headers, query []string) string {
	for _, name := range headers {
		if v := strings.TrimSpace(h.Get(name)); v != "" {
			return decodeWord(v)
		}
	}
	for _, name := range query {
		if v := strings.TrimSpace(q.Get(name)); v != "" {
			return v
		}
	}
	return ""
}

// decodeWord undoes RFC 2047 encoding (=?UTF-8?B?…?=), leaving other values as they are.
func decodeWord(v string) string {
	if !strings.Contains(v, "=?") {
		return v
	}
	out, err := new(mime.WordDecoder).DecodeHeader(v)
	if err != nil {
		return v
	}
	return out
}
