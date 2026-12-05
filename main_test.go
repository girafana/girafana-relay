package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"girafana-relay/internal/forward"
	"girafana-relay/internal/seal"
)

// relayAnswering stands in for the running relay: it answers /v1/test without credentials
// with anonymous, and with the right credentials with 200.
func relayAnswering(t *testing.T, f *forward.Forwarder, anonymous int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+f.Credentials() {
			w.Write([]byte(`{"delivered":1,"skipped":0,"failed":0}`))
			return
		}
		w.WriteHeader(anonymous)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestTestNeedsTheRelayToRefuseWith401(t *testing.T) {
	key, err := seal.ParseKey("gfk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	f := forward.New(forward.Options{Upstream: "http://upstream.invalid", Token: "gfr_test", Key: key})

	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for _, tc := range []struct {
		anonymous int
		code      int
		says      string
	}{
		{http.StatusUnauthorized, 0, "test: sent"},
		{http.StatusOK, 1, "accepted a request without credentials"},
		{http.StatusNotFound, 1, "got 404 instead of 401"},
		{http.StatusInternalServerError, 1, "got 500 instead of 401"},
	} {
		logs.Reset()
		if code := runTest(f, relayAnswering(t, f, tc.anonymous)); code != tc.code {
			t.Errorf("anonymous %d: exit %d, want %d (%s)", tc.anonymous, code, tc.code, logs.String())
		}
		if !strings.Contains(logs.String(), tc.says) {
			t.Errorf("anonymous %d: log %q doesn't say %q", tc.anonymous, logs.String(), tc.says)
		}
	}
}
