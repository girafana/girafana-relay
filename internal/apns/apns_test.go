package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestSignJWTVerifies(t *testing.T) {
	key, _ := testKey(t)
	token, err := SignJWT(key, "KEY123", "TEAM456", time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if string(header) != `{"alg":"ES256","kid":"KEY123"}` {
		t.Fatalf("header %s", header)
	}
	if string(claims) != `{"iat":1800000000,"iss":"TEAM456"}` {
		t.Fatalf("claims %s", claims)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("signature does not verify")
	}
}

type fakeAPNs struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	respond  func(r *http.Request) (int, string)
}

func (f *fakeAPNs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
	status, reason := f.respond(r)
	w.WriteHeader(status)
	if reason != "" {
		_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
	}
}

func newTestClient(t *testing.T, prod, dev *fakeAPNs) *Client {
	t.Helper()
	_, keyPEM := testKey(t)
	c, err := New(Config{KeyPEM: keyPEM, KeyID: "KEY123", TeamID: "TEAM456", Topic: "app.girafana"})
	if err != nil {
		t.Fatal(err)
	}
	prodSrv := httptest.NewUnstartedServer(prod)
	prodSrv.EnableHTTP2 = true
	prodSrv.StartTLS()
	t.Cleanup(prodSrv.Close)
	devSrv := httptest.NewUnstartedServer(dev)
	devSrv.EnableHTTP2 = true
	devSrv.StartTLS()
	t.Cleanup(devSrv.Close)

	// One client that trusts both test servers.
	pool := x509.NewCertPool()
	pool.AddCert(prodSrv.Certificate())
	pool.AddCert(devSrv.Certificate())
	transport := prodSrv.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.RootCAs = pool
	c.UseHosts(prodSrv.URL, devSrv.URL, &http.Client{Transport: transport, Timeout: 5 * time.Second})
	return c
}

func ok(*http.Request) (int, string) { return http.StatusOK, "" }

func TestSendHeadersAndHTTP2(t *testing.T) {
	prod := &fakeAPNs{respond: ok}
	dev := &fakeAPNs{respond: ok}
	c := newTestClient(t, prod, dev)

	token := strings.Repeat("ab", 32)
	res := c.Send(context.Background(), Push{
		Token: token, Env: "production", Payload: []byte(`{"aps":{}}`),
		CollapseID: "group-1", Priority: 5, Expiration: time.Unix(1_900_000_000, 0),
	})
	if res.Outcome != Delivered || res.Env != "production" {
		t.Fatalf("got %+v", res)
	}
	r := prod.requests[0]
	if r.ProtoMajor != 2 {
		t.Fatalf("APNs needs HTTP/2, got %s", r.Proto)
	}
	if r.URL.Path != "/3/device/"+token {
		t.Fatalf("path %s", r.URL.Path)
	}
	checks := map[string]string{
		"apns-topic":       "app.girafana",
		"apns-push-type":   "alert",
		"apns-priority":    "5",
		"apns-collapse-id": "group-1",
		"apns-expiration":  "1900000000",
	}
	for k, want := range checks {
		if got := r.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if !strings.HasPrefix(r.Header.Get("authorization"), "bearer ") {
		t.Errorf("authorization %q", r.Header.Get("authorization"))
	}
	if prod.bodies[0] != `{"aps":{}}` {
		t.Errorf("body %q", prod.bodies[0])
	}
}

func TestProviderTokenIsCached(t *testing.T) {
	prod := &fakeAPNs{respond: ok}
	c := newTestClient(t, prod, &fakeAPNs{respond: ok})
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		c.Send(context.Background(), Push{Token: "aa", Payload: []byte(`{}`)})
	}
	first := prod.requests[0].Header.Get("authorization")
	if prod.requests[2].Header.Get("authorization") != first {
		t.Fatal("token should be reused within 50 minutes")
	}
	now = now.Add(55 * time.Minute)
	c.Send(context.Background(), Push{Token: "aa", Payload: []byte(`{}`)})
	if prod.requests[3].Header.Get("authorization") == first {
		t.Fatal("token should be refreshed after 50 minutes")
	}
}

func TestUnregisteredToken(t *testing.T) {
	prod := &fakeAPNs{respond: func(*http.Request) (int, string) { return http.StatusGone, "Unregistered" }}
	c := newTestClient(t, prod, &fakeAPNs{respond: ok})
	res := c.Send(context.Background(), Push{Token: "aa", Env: "production", Payload: []byte(`{}`)})
	if res.Outcome != TokenInvalid || res.Reason != "Unregistered" {
		t.Fatalf("got %+v", res)
	}
}

func TestSandboxTokenSentAsProductionFallsBack(t *testing.T) {
	prod := &fakeAPNs{respond: func(*http.Request) (int, string) { return http.StatusBadRequest, "BadDeviceToken" }}
	dev := &fakeAPNs{respond: ok}
	c := newTestClient(t, prod, dev)
	res := c.Send(context.Background(), Push{Token: "aa", Env: "production", Payload: []byte(`{}`)})
	if res.Outcome != Delivered || res.Env != "development" {
		t.Fatalf("got %+v", res)
	}
}

func TestBadTokenOnBothSides(t *testing.T) {
	bad := func(*http.Request) (int, string) { return http.StatusBadRequest, "BadDeviceToken" }
	c := newTestClient(t, &fakeAPNs{respond: bad}, &fakeAPNs{respond: bad})
	res := c.Send(context.Background(), Push{Token: "aa", Env: "development", Payload: []byte(`{}`)})
	if res.Outcome != TokenInvalid || res.Env != "development" {
		t.Fatalf("got %+v", res)
	}
}

func TestRetryableErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		reason string
		want   Outcome
	}{
		{http.StatusTooManyRequests, "TooManyRequests", Retry},
		{http.StatusServiceUnavailable, "ServiceUnavailable", Retry},
		{http.StatusRequestEntityTooLarge, "PayloadTooLarge", Rejected},
		{http.StatusBadRequest, "DeviceTokenNotForTopic", TokenInvalid},
	} {
		prod := &fakeAPNs{respond: func(*http.Request) (int, string) { return tc.status, tc.reason }}
		c := newTestClient(t, prod, &fakeAPNs{respond: func(*http.Request) (int, string) { return tc.status, tc.reason }})
		if res := c.Send(context.Background(), Push{Token: "aa", Payload: []byte(`{}`)}); res.Outcome != tc.want {
			t.Errorf("%d %s: got %v want %v", tc.status, tc.reason, res.Outcome, tc.want)
		}
	}
}

func TestParseKeyRejectsGarbage(t *testing.T) {
	if _, err := ParseKey([]byte("not a key")); err == nil {
		t.Fatal("expected error")
	}
}
