package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var tokenA = strings.Repeat("ab", 32)
var tokenB = strings.Repeat("cd", 32)

func TestDeviceLifecycle(t *testing.T) {
	s, _ := Open("")
	d, secret, err := s.CreateDevice(tokenA, "sandbox", "iOS")
	if err != nil {
		t.Fatal(err)
	}
	if d.Env != "development" || d.Platform != "ios" {
		t.Fatalf("got %+v", d)
	}
	if _, err := s.Authenticate(d.ID, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(d.ID, secret+"x"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong secret accepted: %v", err)
	}
	if _, err := s.Authenticate(d.ID, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("empty secret accepted")
	}
	if _, _, err := s.CreateDevice("nothex", "production", "ios"); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad token accepted")
	}
	if _, _, err := s.CreateDevice(tokenA, "staging", "ios"); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad env accepted")
	}
}

func TestHookFanOutAndOrphanCleanup(t *testing.T) {
	s, _ := Open("")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	phone, _, _ := s.CreateDevice(tokenA, "production", "ios")
	mac, _, _ := s.CreateDevice(tokenB, "production", "macos")

	created, err := s.CreateHook(phone.ID, SubscriptionOptions{Ref: "server-1", Label: "Homelab", Critical: true, Resolved: true})
	if err != nil {
		t.Fatal(err)
	}
	hook, token, join := created.Hook, created.Token, created.JoinToken
	if !strings.HasPrefix(token, HookTokenPrefix) || !strings.HasPrefix(join, JoinTokenPrefix) {
		t.Fatalf("tokens %q %q", token, join)
	}
	// The webhook token in alertmanager.yml cannot be used to listen to the hook.
	if _, err := s.Subscribe(mac.ID, token, SubscriptionOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("joined with the webhook token: %v", err)
	}
	if _, err := s.Subscribe(mac.ID, join, SubscriptionOptions{Ref: "server-1", Label: "Homelab"}); err != nil {
		t.Fatal(err)
	}
	// Subscribing again updates instead of duplicating.
	if _, err := s.Subscribe(mac.ID, join, SubscriptionOptions{Ref: "server-1", Label: "Lab", Resolved: true}); err != nil {
		t.Fatal(err)
	}
	// And the join token cannot send alerts.
	if _, _, err := s.HookByToken(join); !errors.Is(err, ErrNotFound) {
		t.Fatal("join token accepted as webhook token")
	}

	got, targets, err := s.HookByToken(token)
	if err != nil || got.ID != hook.ID || len(targets) != 2 {
		t.Fatalf("hook %v targets %d err %v", got.ID, len(targets), err)
	}
	for _, target := range targets {
		if target.Device.ID == mac.ID && (target.Subscription.Label != "Lab" || target.Subscription.Critical) {
			t.Fatalf("mac subscription %+v", target.Subscription)
		}
	}
	if _, _, err := s.HookByToken("gfr_nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown token found")
	}

	if subs := s.Subscriptions(phone.ID); len(subs) != 1 || subs[0].Subscribers != 2 {
		t.Fatalf("subs %+v", subs)
	}

	if err := s.Unsubscribe(phone.ID, hook.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.HookByToken(token); err != nil {
		t.Fatal("hook should live on while the mac listens")
	}
	if err := s.DeleteDevice(mac.ID); err != nil {
		t.Fatal(err)
	}
	// Without devices the hook stays for a while, so a device can join it again.
	if _, targets, err := s.HookByToken(token); err != nil || len(targets) != 0 {
		t.Fatalf("orphaned hook: targets %d err %v", len(targets), err)
	}
	if _, err := s.Subscribe(phone.ID, join, SubscriptionOptions{}); err != nil {
		t.Fatal("rejoining an orphaned hook should work")
	}
	_ = s.Unsubscribe(phone.ID, hook.ID)

	now = now.Add(29 * 24 * time.Hour)
	if n, _ := s.Prune(30*24*time.Hour, 180*24*time.Hour); n != 0 {
		t.Fatalf("pruned %d too early", n)
	}
	now = now.Add(2 * 24 * time.Hour)
	if n, _ := s.Prune(30*24*time.Hour, 180*24*time.Hour); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, _, err := s.HookByToken(token); !errors.Is(err, ErrNotFound) {
		t.Fatal("orphaned hook should be gone after 30 days")
	}
}

func TestInvalidTokenKeepsSubscriptionsUntilPrune(t *testing.T) {
	s, _ := Open("")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	d, secret, _ := s.CreateDevice(tokenA, "production", "ios")
	created, _ := s.CreateHook(d.ID, SubscriptionOptions{})
	token := created.Token

	// A stale failure for an old token must not clear a new one.
	if err := s.InvalidateToken(d.ID, tokenB); err != nil {
		t.Fatal(err)
	}
	if _, targets, _ := s.HookByToken(token); len(targets) != 1 {
		t.Fatal("token cleared by a stale failure")
	}

	_ = s.InvalidateToken(d.ID, tokenA)
	if _, targets, _ := s.HookByToken(token); len(targets) != 0 {
		t.Fatal("dead token still targeted")
	}

	// The app comes back with a new token: the webhook works again.
	if _, err := s.UpdateDevice(d.ID, tokenB, "production"); err != nil {
		t.Fatal(err)
	}
	if _, targets, _ := s.HookByToken(token); len(targets) != 1 {
		t.Fatal("new token not used")
	}

	_ = s.InvalidateToken(d.ID, tokenB)
	now = now.Add(31 * 24 * time.Hour)
	if n, _ := s.Prune(30*24*time.Hour, 180*24*time.Hour); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := s.Authenticate(d.ID, secret); err == nil {
		t.Fatal("pruned device still authenticates")
	}
}

func TestIdleDevicesArePrunedUnlessPushesReachThem(t *testing.T) {
	s, _ := Open("")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	quiet, _, _ := s.CreateDevice(tokenA, "production", "ios")
	busy, busySecret, _ := s.CreateDevice(tokenB, "production", "ios")

	now = now.Add(170 * 24 * time.Hour)
	s.MarkDelivered(busy.ID)
	now = now.Add(20 * 24 * time.Hour)
	if n, _ := s.Prune(30*24*time.Hour, 180*24*time.Hour); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := s.Authenticate(busy.ID, busySecret); err != nil {
		t.Fatal("a device that still gets pushes was pruned")
	}
	if devices, _ := s.Counts(); devices != 1 {
		t.Fatalf("devices %d, quiet %s should be gone", devices, quiet.ID)
	}
}

func TestSameTokenReplacesOlderDevice(t *testing.T) {
	s, _ := Open("")
	old, oldSecret, _ := s.CreateDevice(tokenA, "production", "ios")
	created, _ := s.CreateHook(old.ID, SubscriptionOptions{})

	// The app lost its device secret (restored backup) and registers again with the same token.
	fresh, _, err := s.CreateDevice(tokenA, "production", "ios")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(old.ID, oldSecret); err == nil {
		t.Fatal("older registration of the same token should be gone")
	}
	if _, err := s.Subscribe(fresh.ID, created.JoinToken, SubscriptionOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, targets, _ := s.HookByToken(created.Token); len(targets) != 1 {
		t.Fatalf("targets %d, want 1", len(targets))
	}

	// Moving a device to a token another device holds also removes that other device.
	other, _, _ := s.CreateDevice(tokenB, "production", "macos")
	if _, err := s.UpdateDevice(fresh.ID, tokenB, "production"); err != nil {
		t.Fatal(err)
	}
	if len(s.Subscriptions(other.ID)) != 0 {
		t.Fatal("unexpected subscriptions")
	}
	if devices, _ := s.Counts(); devices != 1 {
		t.Fatalf("devices %d, want 1", devices)
	}
}

func TestHooksPerDeviceAreCapped(t *testing.T) {
	s, _ := Open("")
	d, _, _ := s.CreateDevice(tokenA, "production", "ios")
	other, _, _ := s.CreateDevice(tokenB, "production", "ios")
	var last NewHook
	for i := 0; i < MaxHooksPerDevice; i++ {
		var err error
		if last, err = s.CreateHook(d.ID, SubscriptionOptions{}); err != nil {
			t.Fatalf("hook %d: %v", i, err)
		}
	}
	if _, err := s.CreateHook(d.ID, SubscriptionOptions{}); !errors.Is(err, ErrLimit) {
		t.Fatalf("hook past the cap: %v", err)
	}
	extra, _ := s.CreateHook(other.ID, SubscriptionOptions{})
	if _, err := s.Subscribe(d.ID, extra.JoinToken, SubscriptionOptions{}); !errors.Is(err, ErrLimit) {
		t.Fatalf("join past the cap: %v", err)
	}
	// Updating a hook the device already listens to still works at the cap.
	if _, err := s.Subscribe(d.ID, last.JoinToken, SubscriptionOptions{Label: "x"}); err != nil {
		t.Fatal(err)
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, secret, _ := s.CreateDevice(tokenA, "production", "ios")
	created, _ := s.CreateHook(d.ID, SubscriptionOptions{Ref: "r", Label: "Prod", Critical: true, Resolved: true})
	token := created.Token
	hook, _, _ := s.HookByToken(token)
	if err := s.MarkAlert(hook.ID); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "relay.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{secret, token, created.JoinToken} {
		if strings.Contains(string(data), secret) {
			t.Fatal("secrets must be stored hashed")
		}
	}
	info, _ := os.Stat(filepath.Join(dir, "relay.json"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode %v", info.Mode().Perm())
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Authenticate(d.ID, secret); err != nil {
		t.Fatal(err)
	}
	h, targets, err := reopened.HookByToken(token)
	if err != nil || len(targets) != 1 || h.LastAlertAt == nil {
		t.Fatalf("hook %+v targets %d err %v", h, len(targets), err)
	}
	if sub := targets[0].Subscription; sub.Label != "Prod" || !sub.Critical {
		t.Fatalf("subscription %+v", sub)
	}
	if _, err := reopened.Subscribe(d.ID, created.JoinToken, SubscriptionOptions{}); err != nil {
		t.Fatalf("join token lost on reload: %v", err)
	}
}

func TestSealedHookStaysSealed(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := s.CreateDevice(strings.Repeat("c", 64), "production", "ios")
	created, err := s.CreateHook(d.ID, SubscriptionOptions{Ref: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if subs := s.Subscriptions(d.ID); subs[0].Sealed {
		t.Fatal("a new hook is sealed")
	}
	if err := s.MarkSealed(created.ID); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	hook, _, err := reopened.HookByToken(created.Token)
	if err != nil || !hook.Sealed {
		t.Fatalf("after reload: sealed=%v, %v", hook.Sealed, err)
	}
	if sub, _ := reopened.Subscription(d.ID, created.ID); !sub.Sealed {
		t.Fatal("subscription does not report the seal")
	}
}

func TestOnlyAlertsAndRestoresLockAHook(t *testing.T) {
	s, _ := Open("")
	phone, _, _ := s.CreateDevice(strings.Repeat("c", 64), "production", "ios")
	mac, _, _ := s.CreateDevice(strings.Repeat("d", 64), "production", "macos")
	created, err := s.CreateHook(phone.ID, SubscriptionOptions{Ref: "r", OwnRelay: true})
	if err != nil {
		t.Fatal(err)
	}
	// A device that chose its own relay must not cut off direct alerts before that relay works.
	if _, err := s.Subscribe(mac.ID, created.JoinToken, SubscriptionOptions{Ref: "r", OwnRelay: true}); err != nil {
		t.Fatal(err)
	}
	if hook, _, _ := s.HookByToken(created.Token); hook.Sealed {
		t.Fatal("a device locked the hook before any sealed alert")
	}
}

// The relay lost its data. A Mac with an old copy restores the webhook first, open to direct
// alerts; the iPhone, which saw the lock, rejoins and must close it again.
func TestDeviceThatSawTheLockClosesARestoredHook(t *testing.T) {
	before, _ := Open("")
	dev, _, _ := before.CreateDevice(strings.Repeat("e", 64), "production", "ios")
	made, err := before.CreateHook(dev.ID, SubscriptionOptions{Ref: "r"})
	if err != nil {
		t.Fatal(err)
	}

	s, _ := Open("")
	mac, _, _ := s.CreateDevice(strings.Repeat("f", 64), "production", "macos")
	phone, _, _ := s.CreateDevice(strings.Repeat("e", 64), "production", "ios")
	if h, restored, err := s.SubscribeOrRestore(mac.ID, made.JoinToken, made.Token, SubscriptionOptions{Ref: "r"}); err != nil || !restored || h.Sealed {
		t.Fatalf("stale restore: %+v restored=%v err=%v", h, restored, err)
	}
	h, restored, err := s.SubscribeOrRestore(phone.ID, made.JoinToken, made.Token, SubscriptionOptions{Ref: "r", Sealed: true})
	if err != nil || restored || !h.Sealed {
		t.Fatalf("rejoin with the lock: %+v restored=%v err=%v", h, restored, err)
	}
	if hook, _, _ := s.HookByToken(made.Token); !hook.Sealed {
		t.Fatal("the webhook still takes direct alerts")
	}

	// A restore for a device whose user chose their own relay locks it too.
	again, _ := Open("")
	ipad, _, _ := again.CreateDevice(strings.Repeat("a", 64), "production", "ipados")
	if h, _, err := again.SubscribeOrRestore(ipad.ID, made.JoinToken, made.Token, SubscriptionOptions{Ref: "r", OwnRelay: true}); err != nil || !h.Sealed {
		t.Fatalf("restore with own relay chosen: %+v %v", h, err)
	}
}

func TestLostHookComesBackFromADevice(t *testing.T) {
	token := strings.Repeat("ab", 32)
	before, _ := Open("")
	dev, _, _ := before.CreateDevice(token, "production", "ios")
	made, err := before.CreateHook(dev.ID, SubscriptionOptions{Ref: "server"})
	if err != nil {
		t.Fatal(err)
	}
	if made.Token != HookTokenFor(made.JoinToken) || !ValidJoinToken(made.JoinToken) {
		t.Fatalf("webhook token %q doesn't belong to join token %q", made.Token, made.JoinToken)
	}

	// The relay lost its data. The device registers again and finds its webhook gone.
	s, _ := Open("")
	phone, _, _ := s.CreateDevice(token, "production", "ios")
	if _, err := s.Subscribe(phone.ID, made.JoinToken, SubscriptionOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("join without the webhook token: %v", err)
	}
	// Someone with only the URL can't claim it with a join token of their own.
	theirs := JoinTokenPrefix + randomSecret()
	if _, _, err := s.SubscribeOrRestore(phone.ID, theirs, made.Token, SubscriptionOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restore with a made-up join token: %v", err)
	}
	// A join token unlike the ones the relay hands out isn't restored either.
	weak := JoinTokenPrefix + "x"
	if _, _, err := s.SubscribeOrRestore(phone.ID, weak, HookTokenFor(weak), SubscriptionOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restore with a short join token: %v", err)
	}

	// The device has both: the webhook is back under the same id and URL, still sealed.
	h, restored, err := s.SubscribeOrRestore(phone.ID, made.JoinToken, made.Token, SubscriptionOptions{Ref: "server", Sealed: true})
	if err != nil || !restored || h.ID != made.ID || !h.Sealed {
		t.Fatalf("restore: %+v restored=%v err=%v", h, restored, err)
	}
	if hook, targets, err := s.HookByToken(made.Token); err != nil || hook.ID != made.ID || len(targets) != 1 {
		t.Fatalf("webhook after restore: %+v %d %v", hook, len(targets), err)
	}

	// The next device back joins it as usual.
	mac, _, _ := s.CreateDevice(strings.Repeat("cd", 32), "production", "macos")
	if _, restored, err := s.SubscribeOrRestore(mac.ID, made.JoinToken, made.Token, SubscriptionOptions{}); err != nil || restored {
		t.Fatalf("second device: restored=%v err=%v", restored, err)
	}
	if _, targets, _ := s.HookByToken(made.Token); len(targets) != 2 {
		t.Fatalf("devices after second join: %d", len(targets))
	}
}
