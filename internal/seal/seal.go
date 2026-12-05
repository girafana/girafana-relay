// Package seal encrypts notifications so that only the user's own devices can read them.
//
// A relay the user runs next to Alertmanager seals each notification with a key the Girafana app
// made, and hands it to relay.girafana.app. That relay passes the sealed text on to Apple
// without being able to read it, and the app's notification extension opens it on the device.
// AES-GCM also authenticates: text that was changed, or sealed with another key, does not open.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// KeyPrefix marks seal keys, so secret scanners and people can recognise them.
	KeyPrefix = "gfk_"
	// Version is the format of Envelope and Message.
	Version = 1
	// MaxSealedLength bounds Envelope.Sealed (base64), so the push fits Apple's 4 KB limit.
	MaxSealedLength = 3000

	nonceSize = 12
	tagSize   = 16
	// aad binds the ciphertext to this format, so it cannot be taken for anything else.
	aad = "girafana-sealed-v1"
)

// Message is what a sealed push says. The app shows Title and Body, and uses the other fields
// to decide how loud the notification may be and to recognise alerts it already showed.
type Message struct {
	V        int      `json:"v"`
	SentAt   int64    `json:"t"` // Unix seconds, when the user's relay sealed it
	Status   string   `json:"status"`
	Title    string   `json:"title"`
	Body     string   `json:"body,omitempty"`
	Critical bool     `json:"critical,omitempty"`
	Count    int      `json:"count"`
	Alerts   []string `json:"alerts,omitempty"`
}

// Envelope is what the user's relay posts to relay.girafana.app. Only Status and Critical are
// readable there: they decide which devices get the push and how loud it is. The app checks
// both against the sealed Message and never lets a push be louder than the Message allows.
type Envelope struct {
	V int `json:"v"`
	// ID is the same for every retry of the same notification, so a device is not paged twice.
	ID string `json:"id"`
	// Collapse is the same for every push about one alert group, so a later push replaces the
	// earlier notification on the device.
	Collapse string `json:"collapse"`
	Status   string `json:"status"`
	Critical bool   `json:"critical"`
	Sealed   string `json:"sealed"`
}

// Key is a seal key: 32 random bytes the app made for one webhook.
type Key struct {
	raw [32]byte
}

var (
	ErrKey    = errors.New("not a Girafana seal key")
	ErrSealed = errors.New("sealed text does not open with this key")
)

// ParseKey reads a key in the form the app shows: gfk_ followed by 43 base64url characters.
func ParseKey(s string) (Key, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, KeyPrefix) {
		return Key{}, ErrKey
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, KeyPrefix))
	if err != nil || len(b) != 32 {
		return Key{}, ErrKey
	}
	var k Key
	copy(k.raw[:], b)
	return k, nil
}

// NewKey makes a random key, for tests.
func NewKey() Key {
	var k Key
	if _, err := rand.Read(k.raw[:]); err != nil {
		panic(err)
	}
	return k
}

func (k Key) String() string {
	return KeyPrefix + base64.RawURLEncoding.EncodeToString(k.raw[:])
}

// IngressPrefix marks the credentials Alertmanager or Grafana sends to the user's own relay.
const IngressPrefix = "gfi_"

// IngressToken is what Alertmanager or Grafana must send to the user's own relay
// (Authorization: Bearer). It comes from the seal key one way, so the app and the relay both
// know it without another setting, and a leaked alertmanager.yml doesn't reveal the key.
func (k Key) IngressToken() string {
	return IngressPrefix + base64.RawURLEncoding.EncodeToString(k.subkey("girafana seal v1 ingress"))
}

// subkey derives a separate key for each use, so the encryption key never doubles as a MAC key.
func (k Key) subkey(label string) []byte {
	mac := hmac.New(sha256.New, k.raw[:])
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// Seal encrypts plaintext with AES-256-GCM under a fresh random nonce. The result is base64 of
// nonce, ciphertext and tag, the layout CryptoKit's AES.GCM.SealedBox(combined:) reads.
func (k Key) Seal(plaintext []byte) (string, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return k.sealWithNonce(nonce, plaintext)
}

func (k Key) sealWithNonce(nonce, plaintext []byte) (string, error) {
	gcm, err := k.gcm()
	if err != nil {
		return "", err
	}
	out := gcm.Seal(append([]byte(nil), nonce...), nonce, plaintext, []byte(aad))
	return base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts what Seal made. It fails when the text was changed or sealed with another key.
func (k Key) Open(sealed string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(data) < nonceSize+tagSize {
		return nil, ErrSealed
	}
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, data[:nonceSize], data[nonceSize:], []byte(aad))
	if err != nil {
		return nil, ErrSealed
	}
	return plain, nil
}

func (k Key) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.subkey("girafana seal v1 encrypt"))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Tag is a keyed hash of parts, 32 hex characters. relay.girafana.app sees tags but cannot tell
// what went into them.
func (k Key) Tag(parts ...string) string {
	mac := hmac.New(sha256.New, k.subkey("girafana seal v1 tag"))
	for _, p := range parts {
		fmt.Fprintf(mac, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

var tagPattern = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// Check reports what is wrong with an envelope, or nil. It cannot check the sealed text itself:
// only the user's devices hold the key.
func (e Envelope) Check() error {
	switch {
	case e.V != Version:
		return fmt.Errorf("unsupported version %d", e.V)
	case e.Status != "firing" && e.Status != "resolved":
		return errors.New(`status must be "firing" or "resolved"`)
	case !tagPattern.MatchString(e.ID):
		return errors.New("id must be 16 to 64 lower-case hex characters")
	case !tagPattern.MatchString(e.Collapse):
		return errors.New("collapse must be 16 to 64 lower-case hex characters")
	case len(e.Sealed) > MaxSealedLength:
		return fmt.Errorf("sealed is longer than %d characters", MaxSealedLength)
	}
	data, err := base64.StdEncoding.DecodeString(e.Sealed)
	if err != nil || len(data) < nonceSize+tagSize {
		return errors.New("sealed is not base64 of a sealed message")
	}
	return nil
}
