// Command girafana-relay turns Alertmanager and Grafana webhooks into push notifications for the
// Girafana app. See README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"girafana-relay/internal/apns"
	"girafana-relay/internal/forward"
	"girafana-relay/internal/seal"
	"girafana-relay/internal/server"
	"girafana-relay/internal/store"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check that the relay on RELAY_LISTEN answers, for Docker HEALTHCHECK")
	test := flag.Bool("test", false, "forwarding mode: send a test push to your devices, then exit")
	flag.Parse()

	listen := env("RELAY_LISTEN", ":8080")
	if *healthcheck {
		os.Exit(runHealthcheck(listen))
	}

	log.SetFlags(log.LstdFlags | log.LUTC)
	if os.Getenv("RELAY_FORWARD_TOKEN") != "" {
		fwd, err := newForwarder()
		if err != nil {
			log.Fatal(err)
		}
		if *test {
			os.Exit(runTest(fwd, listen))
		}
		if err := serve(listen, fwd, nil); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *test {
		log.Fatal("-test is for forwarding mode: set RELAY_FORWARD_TOKEN and RELAY_SEAL_KEY")
	}
	if err := run(listen); err != nil {
		log.Fatal(err)
	}
}

// run is the hosted relay: it holds the APNs key and the devices.
func run(listen string) error {
	publicURL := env("RELAY_PUBLIC_URL", "http://localhost:8080")
	dataDir := env("RELAY_DATA", "./data")

	sender, err := newSender()
	if err != nil {
		return err
	}
	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	devices, hooks := st.Counts()
	log.Printf("girafana-relay on %s, public URL %s, %d devices, %d webhooks", listen, publicURL, devices, hooks)

	srv := server.New(server.Options{
		Store:      st,
		Sender:     sender,
		PublicURL:  publicURL,
		TrustProxy: env("RELAY_TRUST_PROXY", "") == "1",
	})
	return serve(listen, srv, func(ctx context.Context) { housekeeping(ctx, st, srv) })
}

// copyAgain is the fix for a wrong token or key, in the app's words.
const copyAgain = "Copy the configuration again from Girafana (Settings > Instant Push > your server > Your Own Relay), then run docker compose up -d."

// newForwarder is the relay in forwarding mode, run by the user next to Alertmanager. It needs
// no APNs key: it seals each notification and hands it to the hosted relay.
func newForwarder() (*forward.Forwarder, error) {
	token := strings.TrimSpace(os.Getenv("RELAY_FORWARD_TOKEN"))
	if !strings.HasPrefix(token, store.HookTokenPrefix) {
		return nil, errors.New("RELAY_FORWARD_TOKEN must start with " + store.HookTokenPrefix + ". " + copyAgain)
	}
	key, err := seal.ParseKey(os.Getenv("RELAY_SEAL_KEY"))
	if err != nil {
		return nil, errors.New("RELAY_SEAL_KEY isn't a valid " + seal.KeyPrefix + " key. " + copyAgain)
	}
	upstream := env("RELAY_UPSTREAM", forward.DefaultUpstream)
	log.Printf("girafana-relay forwarding sealed alerts to %s", upstream)
	return forward.New(forward.Options{Upstream: upstream, Token: token, Key: key}), nil
}

// runTest asks the running relay, over HTTP as Alertmanager or Grafana would, to send a test
// push: first without credentials, which it must refuse, then with them. It runs in the relay's
// own container, so it tests the same version: an image from before credentials is kept out by
// the fixed version in the app's configuration, not by this.
func runTest(f *forward.Forwarder, listen string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	url := "http://" + localAddr(listen) + "/v1/test"

	status, _, err := postTest(ctx, url, "")
	if err != nil {
		log.Printf(msgTestUnreachable, err)
		return 1
	}
	switch {
	case status >= 200 && status < 300:
		log.Print(msgTestOpen)
		return 1
	case status != http.StatusUnauthorized:
		log.Printf(msgTestUnexpected, status)
		return 1
	}
	status, body, err := postTest(ctx, url, "Bearer "+f.Credentials())
	if err != nil {
		log.Printf(msgTestUnreachable, err)
		return 1
	}
	if status != http.StatusOK {
		log.Printf("test: the hosted relay answered %d %s", status, body)
		if hint := forward.Hint(status); hint != "" {
			log.Print(hint)
		}
		return 1
	}
	log.Printf("test: sent, %s", body)
	return 0
}

const (
	msgTestUnreachable = "test: couldn't reach your relay: %v. Run docker compose logs girafana-relay to see why."
	msgTestOpen        = "test: your relay accepted a request without credentials, so anyone who can reach it can send alerts to your devices."
	msgTestUnexpected  = "test: a request without credentials got %d instead of 401. Run docker compose logs girafana-relay to see why."
)

func postTest(ctx context.Context, url, authorization string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return 0, "", err
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
}

// localAddr is where this container reaches its own relay: RELAY_LISTEN, on the loopback
// address when it names no host.
func localAddr(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "127.0.0.1" + listen
	}
	return listen
}

// serve runs handler on listen until SIGINT or SIGTERM, with background work alongside.
func serve(listen string, handler http.Handler, background func(context.Context)) error {
	httpServer := &http.Server{
		Addr:              listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if background != nil {
		go background(ctx)
	}

	errs := make(chan error, 1)
	go func() { errs <- httpServer.ListenAndServe() }()
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return httpServer.Shutdown(shutdownCtx)
}

// newSender builds the APNs client from APNS_* variables, or the dry-run sender when
// APNS_DRY_RUN=1.
func newSender() (apns.Sender, error) {
	if env("APNS_DRY_RUN", "") == "1" {
		log.Printf("APNS_DRY_RUN=1: pushes are logged, not sent")
		return apns.DryRun{}, nil
	}
	keyPEM := []byte(os.Getenv("APNS_KEY"))
	if file := os.Getenv("APNS_KEY_FILE"); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read APNS_KEY_FILE: %w", err)
		}
		keyPEM = data
	}
	if len(keyPEM) == 0 {
		return nil, errors.New("set APNS_KEY_FILE (or APNS_KEY), APNS_KEY_ID and APNS_TEAM_ID, or APNS_DRY_RUN=1 to try the relay without Apple")
	}
	return apns.New(apns.Config{
		KeyPEM: keyPEM,
		KeyID:  strings.TrimSpace(os.Getenv("APNS_KEY_ID")),
		TeamID: strings.TrimSpace(os.Getenv("APNS_TEAM_ID")),
		Topic:  env("APNS_TOPIC", "app.girafana"),
	})
}

// housekeeping forgets idle rate-limit keys and expired retry records. It removes devices whose
// push token stopped working a month ago, devices not heard from in half a year, and webhooks no
// device has listened to for a month.
func housekeeping(ctx context.Context, st *store.Store, srv *server.Server) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			srv.Sweep()
			if n, err := st.Prune(30*24*time.Hour, 180*24*time.Hour); err != nil {
				log.Printf("prune: %v", err)
			} else if n > 0 {
				log.Printf("prune: removed %d unused devices and webhooks", n)
			}
		}
	}
}

func runHealthcheck(listen string) int {
	addr := localAddr(listen)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
