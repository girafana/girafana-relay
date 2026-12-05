package seal

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSealOpens(t *testing.T) {
	k := NewKey()
	sealed, err := k.Seal([]byte(`{"title":"Critical Alert: DiskFull"}`))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := k.Open(sealed)
	if err != nil || string(plain) != `{"title":"Critical Alert: DiskFull"}` {
		t.Fatalf("open = %q, %v", plain, err)
	}

	other := NewKey()
	if _, err := other.Open(sealed); err != ErrSealed {
		t.Fatalf("another key opened it: %v", err)
	}
	data, _ := base64.StdEncoding.DecodeString(sealed)
	data[len(data)-20] ^= 1
	if _, err := k.Open(base64.StdEncoding.EncodeToString(data)); err != ErrSealed {
		t.Fatalf("changed text opened: %v", err)
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k := NewKey()
	s := k.String()
	if !strings.HasPrefix(s, KeyPrefix) || len(s) != len(KeyPrefix)+43 {
		t.Fatalf("key = %q", s)
	}
	parsed, err := ParseKey("  " + s + "\n")
	if err != nil || parsed != k {
		t.Fatalf("parse = %v, %v", parsed, err)
	}
	for _, bad := range []string{"", "gfr_" + s[4:], KeyPrefix + "short", KeyPrefix + strings.Repeat("!", 43)} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) accepted", bad)
		}
	}
}

func TestTagsDependOnKeyAndParts(t *testing.T) {
	k := NewKey()
	if k.Tag("id", "a", "b") != k.Tag("id", "a", "b") {
		t.Fatal("tag is not stable")
	}
	if k.Tag("id", "ab") == k.Tag("id", "a", "b") {
		t.Fatal("parts run together")
	}
	if k.Tag("id", "a") == NewKey().Tag("id", "a") {
		t.Fatal("tag does not depend on the key")
	}
	if len(k.Tag("x")) != 32 {
		t.Fatal("tag length")
	}
}

func TestEnvelopeCheck(t *testing.T) {
	k := NewKey()
	sealed, _ := k.Seal([]byte("{}"))
	good := Envelope{V: 1, ID: k.Tag("id"), Collapse: k.Tag("c"), Status: "firing", Sealed: sealed}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	bad := []Envelope{
		{V: 2, ID: good.ID, Collapse: good.Collapse, Status: "firing", Sealed: sealed},
		{V: 1, ID: good.ID, Collapse: good.Collapse, Status: "pending", Sealed: sealed},
		{V: 1, ID: "XYZ", Collapse: good.Collapse, Status: "firing", Sealed: sealed},
		{V: 1, ID: good.ID, Collapse: good.Collapse, Status: "firing", Sealed: "not base64!"},
		{V: 1, ID: good.ID, Collapse: good.Collapse, Status: "firing", Sealed: strings.Repeat("A", MaxSealedLength+4)},
	}
	for i, e := range bad {
		if e.Check() == nil {
			t.Errorf("envelope %d passed", i)
		}
	}
}

// TestVectorForTheApp pins the format the app's notification extension reads. GirafanaTests has
// the same vector (SealedPushTests.testOpensRelayVector); change both together.
func TestVectorForTheApp(t *testing.T) {
	k, err := ParseKey("gfk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	plain := `{"v":1,"t":1764800000,"status":"firing","title":"Critical Alert: DiskFull","body":"Disk / on db-1 is 97% full.","critical":true,"count":1,"alerts":["DiskFull"]}`
	sealed, err := k.sealWithNonce(nonce, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	const want = "AAECAwQFBgcICQoLSjqrr06OPJ8YakF8kUZAdly0FgHHhy51Rdg9OITSow9qdrbm32p+xEJWocKIWTZ2Yru+IjLvXI5OZJsdC8QfplfcDKK5WKWAe1B1Ry74XPK8OAfiLHBvLoTwF8hEzvutdcmbJVB0BCF69ZsYOsTk7DqqekoC8zEXUO0CIBUHu4E12w38YZHe/6gwz3vwCBPDDAkFL7lTs3Y8zA30NC1NDTRHn0M6pKt9D1R8VGBLF08="
	if sealed != want {
		t.Fatalf("sealed = %s", sealed)
	}
}

// TestIngressTokenForTheApp pins the credentials the app shows for Alertmanager and Grafana.
// GirafanaTests has the same vector (SealedPushTests.testIngressTokenMatchesRelay); change both
// together.
func TestIngressTokenForTheApp(t *testing.T) {
	k, err := ParseKey("gfk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	const want = "gfi_Y4iCyfdpMMKrZg3WdKwdaRx81zCJLyKOCYVRkg-pog0"
	if got := k.IngressToken(); got != want {
		t.Fatalf("ingress token = %s", got)
	}
	if NewKey().IngressToken() == k.IngressToken() {
		t.Fatal("two keys share an ingress token")
	}
}
