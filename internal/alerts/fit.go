package alerts

const (
	// MaxTitle and MaxBody bound the text of a push before it is fitted to Apple's 4 KB.
	MaxTitle = 120
	MaxBody  = 800
	// PushNames and PushNameLength bound the alert names a push carries for the app.
	PushNames      = 20
	PushNameLength = 100
)

// Clip shortens s to at most max characters, ending in "…" when it cut something.
func Clip(s string, max int) string {
	if max < 0 {
		max = 0
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max == 0 {
		return ""
	}
	return string(r[:max-1]) + "…"
}

// PushNamesOf returns the first PushNames alert names, each clipped to PushNameLength.
func (n Notification) PushNamesOf() []string {
	out := make([]string, 0, min(len(n.Names), PushNames))
	for _, name := range n.Names {
		if len(out) == PushNames {
			break
		}
		out = append(out, Clip(name, PushNameLength))
	}
	return out
}

// Fit returns build(bodyLen, nameCount) for the longest body and the most names that make it at
// most max bytes. It keeps the whole body while halving the names, then shortens the body.
func Fit(bodyLen, nameCount, max int, build func(bodyLen, nameCount int) []byte) []byte {
	for ; ; nameCount /= 2 {
		if data := build(bodyLen, nameCount); len(data) <= max {
			return data
		}
		if len(build(0, nameCount)) <= max {
			// The longest body that fits: lo always fits, hi never does.
			lo, hi := 0, bodyLen
			for hi-lo > 1 {
				mid := (lo + hi) / 2
				if len(build(mid, nameCount)) <= max {
					lo = mid
				} else {
					hi = mid
				}
			}
			return build(lo, nameCount)
		}
		if nameCount == 0 {
			return build(0, 0)
		}
	}
}
