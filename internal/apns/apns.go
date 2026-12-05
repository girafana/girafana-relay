// Package apns sends pushes to Apple Push Notification service over HTTP/2 with a token-based
// (.p8) provider key. Standard library only.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Hosts per environment.
const (
	ProductionHost  = "https://api.push.apple.com"
	DevelopmentHost = "https://api.sandbox.push.apple.com"
)

// Push is one notification for one device.
type Push struct {
	Token      string // hex device token
	Env        string // "production" or "development"
	Payload    []byte // JSON, at most 4096 bytes
	CollapseID string // optional, at most 64 bytes
	Priority   int    // 10 (now) or 5 (when convenient); 0 means 10
	Expiration time.Time
}

// Outcome of a push.
type Outcome int

const (
	// Delivered means APNs accepted the push.
	Delivered Outcome = iota
	// TokenInvalid means the token will never work again (app removed, or a token from another
	// app). The caller should stop using it.
	TokenInvalid
	// Rejected means APNs refused this push for a reason a retry will not fix (payload too
	// large, bad collapse id).
	Rejected
	// Retry means a temporary problem (rate limit, APNs down, network). Trying later may work.
	Retry
)

// Result is what came back from APNs.
type Result struct {
	Outcome Outcome
	Status  int
	Reason  string
	// Env is the environment that accepted the token. It differs from the requested one when a
	// sandbox token was sent as production or the other way round.
	Env string
}

// Sender sends pushes. The relay uses Client in production and a fake in tests.
type Sender interface {
	Send(ctx context.Context, p Push) Result
}

// Config holds the provider key and the app's topic.
type Config struct {
	KeyPEM []byte // contents of AuthKey_XXXXXXXXXX.p8
	KeyID  string
	TeamID string
	Topic  string // the app's bundle id
}

// Client talks to APNs.
type Client struct {
	http  *http.Client
	key   *ecdsa.PrivateKey
	keyID string
	team  string
	topic string
	hosts map[string]string

	mu       sync.Mutex
	jwt      string
	jwtIssue time.Time
	now      func() time.Time
}

// New parses the provider key and returns a client.
func New(cfg Config) (*Client, error) {
	key, err := ParseKey(cfg.KeyPEM)
	if err != nil {
		return nil, err
	}
	if cfg.KeyID == "" || cfg.TeamID == "" || cfg.Topic == "" {
		return nil, errors.New("apns: key id, team id and topic are required")
	}
	return &Client{
		http: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        10,
				IdleConnTimeout:     5 * time.Minute,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
		key:   key,
		keyID: cfg.KeyID,
		team:  cfg.TeamID,
		topic: cfg.Topic,
		hosts: map[string]string{"production": ProductionHost, "development": DevelopmentHost},
		now:   time.Now,
	}, nil
}

// UseHosts points the client at other servers and HTTP client (tests).
func (c *Client) UseHosts(production, development string, httpClient *http.Client) {
	c.hosts = map[string]string{"production": production, "development": development}
	if httpClient != nil {
		c.http = httpClient
	}
}

// ParseKey reads an APNs .p8 key (PKCS#8, P-256).
func ParseKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("apns: key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns: parse key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("apns: key is not an ECDSA key")
	}
	return key, nil
}

// providerToken returns a cached JWT. Apple wants it refreshed between 20 and 60 minutes.
func (c *Client) providerToken(force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !force && c.jwt != "" && now.Sub(c.jwtIssue) < 50*time.Minute {
		return c.jwt, nil
	}
	if force && c.jwt != "" && now.Sub(c.jwtIssue) < 20*time.Minute {
		// Apple rejects tokens refreshed more often than every 20 minutes (TooManyProviderTokenUpdates).
		return c.jwt, nil
	}
	token, err := SignJWT(c.key, c.keyID, c.team, now)
	if err != nil {
		return "", err
	}
	c.jwt = token
	c.jwtIssue = now
	return token, nil
}

// SignJWT makes an ES256 provider token.
func SignJWT(key *ecdsa.PrivateKey, keyID, teamID string, issuedAt time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": keyID})
	claims, _ := json.Marshal(map[string]any{"iss": teamID, "iat": issuedAt.Unix()})
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", fmt.Errorf("apns: sign token: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// Send delivers one push. A token sent to the wrong environment is retried once on the other
// one, and an expired provider token is refreshed once.
func (c *Client) Send(ctx context.Context, p Push) Result {
	env := p.Env
	if env != "development" {
		env = "production"
	}
	res := c.sendOnce(ctx, p, env, false)
	if res.Outcome == Retry && (res.Reason == "ExpiredProviderToken" || res.Reason == "InvalidProviderToken") {
		res = c.sendOnce(ctx, p, env, true)
	}
	if res.Outcome == TokenInvalid && res.Reason == "BadDeviceToken" {
		// A development build registered a sandbox token (or the reverse). Try the other side once.
		other := "development"
		if env == "development" {
			other = "production"
		}
		// Only a definite "bad token" on both sides drops the token; a hiccup on the other side
		// is worth a retry later.
		if alt := c.sendOnce(ctx, p, other, false); alt.Outcome == Delivered || alt.Outcome == Retry {
			return alt
		}
	}
	return res
}

func (c *Client) sendOnce(ctx context.Context, p Push, env string, refreshToken bool) Result {
	jwt, err := c.providerToken(refreshToken)
	if err != nil {
		log.Printf("apns: %v", err)
		return Result{Outcome: Retry, Reason: "ProviderTokenError", Env: env}
	}
	url := c.hosts[env] + "/3/device/" + p.Token
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(p.Payload))
	if err != nil {
		return Result{Outcome: Rejected, Reason: "BadRequest", Env: env}
	}
	priority := p.Priority
	if priority == 0 {
		priority = 10
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", c.topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", strconv.Itoa(priority))
	req.Header.Set("content-type", "application/json")
	if p.CollapseID != "" {
		req.Header.Set("apns-collapse-id", p.CollapseID)
	}
	if !p.Expiration.IsZero() {
		req.Header.Set("apns-expiration", strconv.FormatInt(p.Expiration.Unix(), 10))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return Result{Outcome: Retry, Reason: "Network", Env: env}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return classify(resp.StatusCode, body, env)
}

func classify(status int, body []byte, env string) Result {
	var parsed struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &parsed)
	res := Result{Status: status, Reason: parsed.Reason, Env: env}
	switch {
	case status == http.StatusOK:
		res.Outcome = Delivered
	case status == http.StatusGone:
		res.Outcome = TokenInvalid
	case status == http.StatusBadRequest && (parsed.Reason == "BadDeviceToken" || parsed.Reason == "DeviceTokenNotForTopic"):
		res.Outcome = TokenInvalid
	case status == http.StatusForbidden && (parsed.Reason == "ExpiredProviderToken" || parsed.Reason == "InvalidProviderToken"):
		res.Outcome = Retry
	case status == http.StatusTooManyRequests || status >= 500:
		res.Outcome = Retry
	default:
		res.Outcome = Rejected
	}
	return res
}

// DryRun logs that a push would have been sent, without its content, and reports it delivered.
// For running the relay locally without an APNs key.
type DryRun struct{}

// Send implements Sender.
func (DryRun) Send(_ context.Context, p Push) Result {
	suffix := p.Token
	if len(suffix) > 8 {
		suffix = suffix[len(suffix)-8:]
	}
	log.Printf("apns dry run: token …%s env=%s bytes=%d", suffix, p.Env, len(p.Payload))
	return Result{Outcome: Delivered, Status: http.StatusOK, Env: p.Env}
}
