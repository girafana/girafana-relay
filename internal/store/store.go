// Package store keeps the relay's only state: devices, webhooks and which device listens to
// which webhook. It never holds alert content. Secrets (device secrets, webhook tokens and join
// tokens) are stored as SHA-256 hashes, so a copy of the data file cannot be used to send or
// receive pushes.
package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// HookTokenPrefix marks webhook tokens (in the URL Alertmanager posts to) so secret scanners
	// and people can recognise them.
	HookTokenPrefix = "gfr_"
	// JoinTokenPrefix marks join tokens. A join token lets another device of the same person
	// listen to a webhook. The webhook token is derived from it one way (HookTokenFor), so the
	// URL in alertmanager.yml can send alerts but cannot be used to receive them, while the
	// devices, which keep the join token, can bring a lost webhook back under the same URL.
	JoinTokenPrefix = "gfj_"
	// MaxHooksPerDevice caps how many webhooks one device listens to.
	MaxHooksPerDevice = 50
)

var (
	ErrNotFound     = errors.New("not found")
	ErrUnauthorized = errors.New("unauthorized")
	ErrInvalid      = errors.New("invalid")
	ErrLimit        = errors.New("limit reached")
)

// Device is one app install that can receive pushes.
type Device struct {
	ID         string    `json:"id"`
	SecretHash string    `json:"secretHash"`
	Token      string    `json:"token"` // APNs device token, hex. Empty after APNs reported it dead.
	Env        string    `json:"env"`   // "production" or "development" (APNs sandbox)
	Platform   string    `json:"platform"`
	CreatedAt  time.Time `json:"createdAt"`
	// SeenAt is the last time the app called the relay or a push reached the device.
	SeenAt time.Time `json:"seenAt"`
}

// Hook is one webhook URL. Alertmanager or Grafana posts to it; every subscribed device gets the push.
type Hook struct {
	ID          string     `json:"id"`
	TokenHash   string     `json:"tokenHash"`
	JoinHash    string     `json:"joinHash"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastAlertAt *time.Time `json:"lastAlertAt,omitempty"`
	// OrphanedAt is set while no device listens to the hook. Prune deletes it after a while.
	OrphanedAt *time.Time `json:"orphanedAt,omitempty"`
	// Sealed is set once the user's own relay posted sealed alerts to the hook. From then on it
	// takes only sealed alerts, so a leaked token cannot put readable text on the devices.
	Sealed bool `json:"sealed,omitempty"`
}

// Subscription links a device to a hook with that device's own preferences.
type Subscription struct {
	HookID    string    `json:"hookId"`
	DeviceID  string    `json:"deviceId"`
	Ref       string    `json:"ref,omitempty"`   // the app's own id for the server, echoed back in pushes
	Label     string    `json:"label,omitempty"` // server name, shown as the notification subtitle
	Critical  bool      `json:"critical"`        // may this device get Critical Alerts from this hook
	Resolved  bool      `json:"resolved"`        // does this device want "resolved" pushes
	CreatedAt time.Time `json:"createdAt"`
}

// SubscriptionOptions are the per-device settings a device sends when it subscribes.
type SubscriptionOptions struct {
	Ref      string
	Label    string
	Critical bool
	Resolved bool
	// Sealed: the device saw this relay report the hook locked to sealed alerts. A join or a
	// restore locks it again, so a device with an older copy that restored it first can't leave
	// it open to direct alerts.
	Sealed bool
	// OwnRelay: the user chose their own relay for the hook, but it may not have sent an alert
	// yet. Only a restore locks for it: locking an existing hook would cut off direct alerts
	// before the user's relay works, so that waits for the first sealed alert.
	OwnRelay bool
}

// Target is a device that should get a push for a hook, with its subscription settings.
type Target struct {
	Device       Device
	Subscription Subscription
}

// SubscriptionStatus is what a device sees when it lists its subscriptions.
type SubscriptionStatus struct {
	Subscription
	LastAlertAt *time.Time
	Subscribers int
	Sealed      bool
}

// NewHook is a freshly made hook with its two tokens, which are only ever shown once.
type NewHook struct {
	Hook
	Token     string
	JoinToken string
}

type snapshot struct {
	Version       int            `json:"version"`
	Devices       []Device       `json:"devices"`
	Hooks         []Hook         `json:"hooks"`
	Subscriptions []Subscription `json:"subscriptions"`
}

// Store is an in-memory index persisted to a single JSON file after every change.
type Store struct {
	mu   sync.Mutex
	path string // empty: memory only (tests)

	devices     map[string]*Device
	hooks       map[string]*Hook
	hooksByHash map[string]string                   // webhook token hash -> hook id
	hooksByJoin map[string]string                   // join token hash -> hook id
	subs        map[string]map[string]*Subscription // hook id -> device id -> subscription

	now func() time.Time
}

// Open loads the store from dir/relay.json, creating dir when needed. An empty dir keeps
// everything in memory.
func Open(dir string) (*Store, error) {
	s := &Store{
		devices:     map[string]*Device{},
		hooks:       map[string]*Hook{},
		hooksByHash: map[string]string{},
		hooksByJoin: map[string]string{},
		subs:        map[string]map[string]*Subscription{},
		now:         time.Now,
	}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s.path = filepath.Join(dir, "relay.json")
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read store: %w", err)
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parse store: %w", err)
	}
	for i := range snap.Devices {
		d := snap.Devices[i]
		s.devices[d.ID] = &d
	}
	for i := range snap.Hooks {
		h := snap.Hooks[i]
		s.hooks[h.ID] = &h
		s.hooksByHash[h.TokenHash] = h.ID
		if h.JoinHash != "" {
			s.hooksByJoin[h.JoinHash] = h.ID
		}
	}
	for i := range snap.Subscriptions {
		sub := snap.Subscriptions[i]
		if s.devices[sub.DeviceID] == nil || s.hooks[sub.HookID] == nil {
			continue
		}
		if s.subs[sub.HookID] == nil {
			s.subs[sub.HookID] = map[string]*Subscription{}
		}
		s.subs[sub.HookID][sub.DeviceID] = &sub
	}
	return s, nil
}

// SetClock replaces the time source (tests).
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// Hash returns the stored form of a secret.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// HookTokenFor returns the webhook token that belongs to a join token. It can't be turned back
// into the join token, so the webhook URL gives no way to listen to the webhook.
func HookTokenFor(joinToken string) string {
	return HookTokenPrefix + base64.RawURLEncoding.EncodeToString(derive(joinToken, "girafana webhook token v1"))
}

// hookIDFor returns the id of the hook behind a join token, so a restored hook keeps its id.
func hookIDFor(joinToken string) string {
	return hex.EncodeToString(derive(joinToken, "girafana webhook id v1")[:12])
}

func derive(key, label string) []byte {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(label))
	return m.Sum(nil)
}

// ValidJoinToken reports whether s has the form of a join token the relay hands out.
func ValidJoinToken(s string) bool {
	raw, ok := strings.CutPrefix(s, JoinTokenPrefix)
	if !ok || len(raw) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && len(b) == 32
}

func randomSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ValidToken reports whether s looks like an APNs device token (hex, 32 to 200 bytes).
func ValidToken(token string) bool {
	if len(token) < 64 || len(token) > 400 || len(token)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(token)
	return err == nil
}

// NormalizeEnv maps the app's environment names onto "production" or "development".
func NormalizeEnv(env string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "production", "prod", "":
		return "production", true
	case "development", "sandbox", "dev":
		return "development", true
	}
	return "", false
}

// CreateDevice registers a new device and returns it with its secret. The secret is shown once.
// Older devices with the same APNs token are removed: a token belongs to one app install, so
// they are earlier registrations of this same install, and keeping them would double every push.
func (s *Store) CreateDevice(token, env, platform string) (Device, string, error) {
	if !ValidToken(token) {
		return Device{}, "", fmt.Errorf("%w: device token", ErrInvalid)
	}
	env, ok := NormalizeEnv(env)
	if !ok {
		return Device{}, "", fmt.Errorf("%w: environment", ErrInvalid)
	}
	platform = normalizePlatform(platform)
	secret := randomSecret()
	token = strings.ToLower(token)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	d := &Device{
		ID:         randomID(),
		SecretHash: Hash(secret),
		Token:      token,
		Env:        env,
		Platform:   platform,
		CreatedAt:  now,
		SeenAt:     now,
	}
	s.retireTokenLocked(token, "")
	s.devices[d.ID] = d
	if err := s.saveLocked(); err != nil {
		delete(s.devices, d.ID)
		return Device{}, "", err
	}
	return *d, secret, nil
}

func (s *Store) retireTokenLocked(token, keepID string) {
	for id, other := range s.devices {
		if id != keepID && other.Token == token {
			s.deleteDeviceLocked(id)
		}
	}
}

func normalizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "macos", "mac", "osx":
		return "macos"
	case "ipados":
		return "ipados"
	default:
		return "ios"
	}
}

// Authenticate checks a device id and secret and marks the device as seen.
func (s *Store) Authenticate(id, secret string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil || secret == "" {
		return Device{}, ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(d.SecretHash), []byte(Hash(secret))) != 1 {
		return Device{}, ErrUnauthorized
	}
	d.SeenAt = s.now().UTC()
	return *d, nil
}

// UpdateDevice replaces the APNs token and environment, for example after the token rotated or
// the app was reinstalled.
func (s *Store) UpdateDevice(id, token, env string) (Device, error) {
	if !ValidToken(token) {
		return Device{}, fmt.Errorf("%w: device token", ErrInvalid)
	}
	env, ok := NormalizeEnv(env)
	if !ok {
		return Device{}, fmt.Errorf("%w: environment", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil {
		return Device{}, ErrNotFound
	}
	token = strings.ToLower(token)
	if d.Token == token && d.Env == env {
		return *d, nil
	}
	s.retireTokenLocked(token, id)
	d.Token = token
	d.Env = env
	return *d, s.saveLocked()
}

// DeleteDevice removes a device, its subscriptions and every hook nobody listens to any more.
func (s *Store) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices[id] == nil {
		return ErrNotFound
	}
	s.deleteDeviceLocked(id)
	return s.saveLocked()
}

func (s *Store) deleteDeviceLocked(id string) {
	delete(s.devices, id)
	for hookID, subs := range s.subs {
		if _, ok := subs[id]; ok {
			delete(subs, id)
			s.orphanIfEmptyLocked(hookID)
		}
	}
}

// orphanIfEmptyLocked marks a hook that no device listens to any more. It keeps working as a
// URL (answering 410) so a device can join it again, for example after notifications were
// turned off and on, without the Alertmanager config changing. Prune deletes it later.
func (s *Store) orphanIfEmptyLocked(hookID string) {
	if len(s.subs[hookID]) > 0 {
		return
	}
	delete(s.subs, hookID)
	if h := s.hooks[hookID]; h != nil && h.OrphanedAt == nil {
		now := s.now().UTC()
		h.OrphanedAt = &now
	}
}

func (s *Store) deleteHookLocked(hookID string) {
	delete(s.subs, hookID)
	if h := s.hooks[hookID]; h != nil {
		delete(s.hooksByHash, h.TokenHash)
		delete(s.hooksByJoin, h.JoinHash)
		delete(s.hooks, hookID)
	}
}

func (s *Store) hookCountLocked(deviceID string) int {
	n := 0
	for _, subs := range s.subs {
		if subs[deviceID] != nil {
			n++
		}
	}
	return n
}

// CreateHook makes a new webhook, subscribes the device to it and returns its tokens once.
func (s *Store) CreateHook(deviceID string, opts SubscriptionOptions) (NewHook, error) {
	join := JoinTokenPrefix + randomSecret()
	token := HookTokenFor(join)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices[deviceID] == nil {
		return NewHook{}, ErrNotFound
	}
	if s.hookCountLocked(deviceID) >= MaxHooksPerDevice {
		return NewHook{}, ErrLimit
	}
	now := s.now().UTC()
	h := &Hook{ID: hookIDFor(join), TokenHash: Hash(token), JoinHash: Hash(join), CreatedAt: now}
	s.hooks[h.ID] = h
	s.hooksByHash[h.TokenHash] = h.ID
	s.hooksByJoin[h.JoinHash] = h.ID
	s.subs[h.ID] = map[string]*Subscription{deviceID: newSubscription(h.ID, deviceID, opts, now)}
	if err := s.saveLocked(); err != nil {
		s.deleteHookLocked(h.ID)
		return NewHook{}, err
	}
	return NewHook{Hook: *h, Token: token, JoinToken: join}, nil
}

func newSubscription(hookID, deviceID string, opts SubscriptionOptions, now time.Time) *Subscription {
	return &Subscription{
		HookID:    hookID,
		DeviceID:  deviceID,
		Ref:       truncate(opts.Ref, 64),
		Label:     truncate(opts.Label, 64),
		Critical:  opts.Critical,
		Resolved:  opts.Resolved,
		CreatedAt: now,
	}
}

// Subscribe adds the device to the hook behind a join token, or updates its settings when it
// already listens.
func (s *Store) Subscribe(deviceID, joinToken string, opts SubscriptionOptions) (Hook, error) {
	h, _, err := s.SubscribeOrRestore(deviceID, joinToken, "", opts)
	return h, err
}

// SubscribeOrRestore is Subscribe, except that a hook the relay doesn't know is made again when
// webhookToken is the token that belongs to joinToken. That happens after the relay lost its
// data: every device keeps both tokens, so the first one back restores the hook under the same
// URL and Alertmanager never notices. Someone with only the URL can't do this, because no join
// token they make up leads to it. restored is true when the hook was made again.
func (s *Store) SubscribeOrRestore(deviceID, joinToken, webhookToken string, opts SubscriptionOptions) (h Hook, restored bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices[deviceID] == nil {
		return Hook{}, false, ErrNotFound
	}
	hookID, ok := s.hooksByJoin[Hash(joinToken)]
	if !ok {
		if webhookToken == "" {
			return Hook{}, false, ErrNotFound
		}
		hook, err := s.restoreLocked(deviceID, joinToken, webhookToken, opts)
		if err != nil {
			return Hook{}, false, err
		}
		return hook, true, nil
	}
	hook, err := s.joinLocked(deviceID, hookID, opts)
	return hook, false, err
}

func (s *Store) restoreLocked(deviceID, joinToken, webhookToken string, opts SubscriptionOptions) (Hook, error) {
	if !ValidJoinToken(joinToken) ||
		subtle.ConstantTimeCompare([]byte(webhookToken), []byte(HookTokenFor(joinToken))) != 1 {
		return Hook{}, ErrNotFound
	}
	id := hookIDFor(joinToken)
	if _, taken := s.hooksByHash[Hash(webhookToken)]; taken || s.hooks[id] != nil {
		return Hook{}, ErrNotFound
	}
	if s.hookCountLocked(deviceID) >= MaxHooksPerDevice {
		return Hook{}, ErrLimit
	}
	now := s.now().UTC()
	h := &Hook{ID: id, TokenHash: Hash(webhookToken), JoinHash: Hash(joinToken), CreatedAt: now, Sealed: opts.Sealed || opts.OwnRelay}
	s.hooks[h.ID] = h
	s.hooksByHash[h.TokenHash] = h.ID
	s.hooksByJoin[h.JoinHash] = h.ID
	s.subs[h.ID] = map[string]*Subscription{deviceID: newSubscription(h.ID, deviceID, opts, now)}
	if err := s.saveLocked(); err != nil {
		s.deleteHookLocked(h.ID)
		return Hook{}, err
	}
	return *h, nil
}

func (s *Store) joinLocked(deviceID, hookID string, opts SubscriptionOptions) (Hook, error) {
	h := s.hooks[hookID]
	now := s.now().UTC()
	if s.subs[hookID] == nil {
		s.subs[hookID] = map[string]*Subscription{}
	}
	if existing := s.subs[hookID][deviceID]; existing != nil {
		existing.Ref = truncate(opts.Ref, 64)
		existing.Label = truncate(opts.Label, 64)
		existing.Critical = opts.Critical
		existing.Resolved = opts.Resolved
	} else {
		if s.hookCountLocked(deviceID) >= MaxHooksPerDevice {
			return Hook{}, ErrLimit
		}
		s.subs[hookID][deviceID] = newSubscription(hookID, deviceID, opts, now)
	}
	h.OrphanedAt = nil
	if opts.Sealed {
		h.Sealed = true
	}
	return *h, s.saveLocked()
}

// Unsubscribe removes the device from a hook. A hook without devices stops sending pushes and is
// deleted by Prune unless a device joins it again.
func (s *Store) Unsubscribe(deviceID, hookID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	subs := s.subs[hookID]
	if subs == nil || subs[deviceID] == nil {
		return ErrNotFound
	}
	delete(subs, deviceID)
	s.orphanIfEmptyLocked(hookID)
	return s.saveLocked()
}

// Subscriptions lists the hooks a device listens to, newest first.
func (s *Store) Subscriptions(deviceID string) []SubscriptionStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SubscriptionStatus
	for hookID, subs := range s.subs {
		sub := subs[deviceID]
		if sub == nil {
			continue
		}
		out = append(out, s.statusLocked(hookID, sub))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Subscription returns one of the device's subscriptions with the hook's status.
func (s *Store) Subscription(deviceID, hookID string) (SubscriptionStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.subs[hookID][deviceID]
	if sub == nil {
		return SubscriptionStatus{}, ErrNotFound
	}
	return s.statusLocked(hookID, sub), nil
}

func (s *Store) statusLocked(hookID string, sub *Subscription) SubscriptionStatus {
	status := SubscriptionStatus{Subscription: *sub, Subscribers: len(s.subs[hookID])}
	if h := s.hooks[hookID]; h != nil {
		status.Sealed = h.Sealed
		if h.LastAlertAt != nil {
			t := *h.LastAlertAt
			status.LastAlertAt = &t
		}
	}
	return status
}

// HookByToken finds the hook for a webhook token and the devices that should get its pushes.
// Devices whose APNs token is gone are left out.
func (s *Store) HookByToken(token string) (Hook, []Target, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hookID, ok := s.hooksByHash[Hash(token)]
	if !ok {
		return Hook{}, nil, ErrNotFound
	}
	h := s.hooks[hookID]
	var targets []Target
	for deviceID, sub := range s.subs[hookID] {
		d := s.devices[deviceID]
		if d == nil || d.Token == "" {
			continue
		}
		targets = append(targets, Target{Device: *d, Subscription: *sub})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Device.ID < targets[j].Device.ID })
	return *h, targets, nil
}

// MarkAlert records that a webhook arrived. The app shows it, so people can see their
// Alertmanager reaches the relay. It is written to disk the first time and at most every ten
// minutes after that.
func (s *Store) MarkAlert(hookID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hooks[hookID]
	if h == nil {
		return ErrNotFound
	}
	now := s.now().UTC()
	persist := h.LastAlertAt == nil || now.Sub(*h.LastAlertAt) > 10*time.Minute
	h.LastAlertAt = &now
	if !persist {
		return nil
	}
	return s.saveLocked()
}

// MarkSealed notes that the user's own relay uses the hook, so it takes only sealed alerts.
func (s *Store) MarkSealed(hookID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hooks[hookID]
	if h == nil {
		return ErrNotFound
	}
	if h.Sealed {
		return nil
	}
	h.Sealed = true
	return s.saveLocked()
}

// MarkDelivered records that a push reached the device, which keeps it from being pruned even
// when the app is rarely opened. Saved with the next change.
func (s *Store) MarkDelivered(deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.devices[deviceID]; d != nil {
		d.SeenAt = s.now().UTC()
	}
}

// InvalidateToken clears a device's APNs token after APNs said it is no longer valid. The device
// and its subscriptions stay, so the app can send a fresh token after a reinstall and keep its
// webhooks. It only clears the token when it is still the one that failed.
func (s *Store) InvalidateToken(deviceID, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[deviceID]
	if d == nil || d.Token != token {
		return nil
	}
	d.Token = ""
	return s.saveLocked()
}

// SetEnv records the APNs environment that actually accepted the device's token.
func (s *Store) SetEnv(deviceID, token, env string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[deviceID]
	if d == nil || d.Token != token || d.Env == env {
		return nil
	}
	d.Env = env
	return s.saveLocked()
}

// Prune removes devices without a working token that have not been seen for orphanAfter,
// devices not seen at all for idleAfter (no app call and no delivered push), and hooks no device
// has listened to for orphanAfter. It returns how many devices and hooks it removed.
func (s *Store) Prune(orphanAfter, idleAfter time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	removed := 0
	for id, d := range s.devices {
		dead := d.Token == "" && d.SeenAt.Before(now.Add(-orphanAfter))
		idle := d.SeenAt.Before(now.Add(-idleAfter))
		if dead || idle {
			s.deleteDeviceLocked(id)
			removed++
		}
	}
	for id, h := range s.hooks {
		if h.OrphanedAt != nil && h.OrphanedAt.Before(now.Add(-orphanAfter)) {
			s.deleteHookLocked(id)
			removed++
		}
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, s.saveLocked()
}

// Counts reports the number of devices and hooks.
func (s *Store) Counts() (devices, hooks int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.devices), len(s.hooks)
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	snap := snapshot{Version: 1}
	for _, d := range s.devices {
		snap.Devices = append(snap.Devices, *d)
	}
	for _, h := range s.hooks {
		snap.Hooks = append(snap.Hooks, *h)
	}
	for _, subs := range s.subs {
		for _, sub := range subs {
			snap.Subscriptions = append(snap.Subscriptions, *sub)
		}
	}
	sort.Slice(snap.Devices, func(i, j int) bool { return snap.Devices[i].ID < snap.Devices[j].ID })
	sort.Slice(snap.Hooks, func(i, j int) bool { return snap.Hooks[i].ID < snap.Hooks[j].ID })
	sort.Slice(snap.Subscriptions, func(i, j int) bool {
		a, b := snap.Subscriptions[i], snap.Subscriptions[j]
		if a.HookID != b.HookID {
			return a.HookID < b.HookID
		}
		return a.DeviceID < b.DeviceID
	})
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".relay-*.json")
	if err != nil {
		return fmt.Errorf("write store: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write store: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return fmt.Errorf("write store: %w", err)
	}
	return nil
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
