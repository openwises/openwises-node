// Command modproxy is the OpenWises content-moderation proxy that sits in
// front of the instance gateway (Go port of platform/app/modproxy.py, run in
// Python as `uvicorn app.modproxy:app --host 127.0.0.1 --port 3426`).
//
// Configuration is the Python service's, unchanged:
//
//	MODPROXY_HOST / MODPROXY_PORT     listen address (default 127.0.0.1:3426);
//	                                  --host/--port override them
//	MODPROXY_UPSTREAM, MODPROXY_MODE, MODPROXY_BLOCK_SCORE, MODPROXY_FLAG_SCORE,
//	MODPROXY_DEFAULT_CONCURRENCY, MODPROXY_PLATFORM_URL, MODPROXY_MAIN_HOST,
//	MODPROXY_KV_TTL                   see internal/modproxy
//	MODPROXY_WORKSPACE_USER_PREFIX     workspace account prefix (default u_)
//	MODPROXY_SERVER_PUBLIC_IPS         this server's public addresses (comma
//	                                  separated), to tell a workspace using
//	                                  the public URL from an outside caller
//	MODPROXY_METER                     off (default) | shadow | enforce: the
//	                                  per-user dollar meter (internal/metering);
//	                                  creates metering_ledger when not off
//	MODPROXY_PRICES                    optional price file over the built-in
//	                                  Claude list prices (internal/metering);
//	                                  re-read when it changes
//	MODPROXY_LIMITS                    optional per-AI-family allowances per
//	                                  plan (internal/familylimits, written by
//	                                  the instance web); re-read when it changes
//	PLATFORM_DATA_DIR                 platform.db (default ~/.local/share/api-platform)
//	PLATFORM_CONFIG_DIR               master.key, session.secret
//	                                  (default ~/.config/api-platform)
//
//	MODPROXY_SCHEMA / --schema         verify (default): no DDL at start; a
//	                                  read-only check that every table, column
//	                                  and index the proxy needs exists exactly
//	                                  as created, else exit 1 naming what is
//	                                  missing. create: Python's CREATE TABLE/
//	                                  INDEX IF NOT EXISTS, for fresh installs.
//
// Deliberate differences: a missing or invalid master.key stops the service
// (exit 1) instead of silently creating a new key, and schema creation at
// start is opt-in (--schema=create).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/metering"
	"openwises/platform/internal/modproxy"
)

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("modproxy", flag.ContinueOnError)
	host := fs.String("host", envOr("MODPROXY_HOST", "127.0.0.1"), "listen host")
	port := fs.String("port", envOr("MODPROXY_PORT", "3426"), "listen port")
	schema := fs.String("schema", envOr("MODPROXY_SCHEMA", string(modproxy.SchemaVerify)),
		"verify: read-only schema check, no DDL (default); create: CREATE IF NOT EXISTS for fresh installs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	mode, err := modproxy.ParseSchemaMode(*schema)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	home, _ := os.UserHomeDir()
	if h := os.Getenv("HOME"); h != "" {
		home = h
	}
	dataDir := envOr("PLATFORM_DATA_DIR", filepath.Join(home, ".local/share/api-platform"))
	configDir := envOr("PLATFORM_CONFIG_DIR", filepath.Join(home, ".config/api-platform"))
	cfg, err := modproxy.ConfigFromEnv(os.LookupEnv, filepath.Join(configDir, "session.secret"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cipher, err := modproxy.LoadMasterKey(filepath.Join(configDir, "master.key"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	db, err := modproxy.OpenPlatformDB(filepath.Join(dataDir, "platform.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "modproxy: platform database unavailable")
		return 1
	}
	defer db.Close()
	meterMode, err := metering.ParseMode(os.Getenv("MODPROXY_METER"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var meter *metering.Meter
	if meterMode != metering.ModeOff {
		prices := metering.DefaultPrices()
		if pf := strings.TrimSpace(os.Getenv("MODPROXY_PRICES")); pf != "" {
			if prices, err = metering.LoadPrices(pf); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		meter = metering.New(meterMode, db, prices)
		meter.PricesPath = strings.TrimSpace(os.Getenv("MODPROXY_PRICES"))
		if lf := strings.TrimSpace(os.Getenv("MODPROXY_LIMITS")); lf != "" {
			meter.Family = &metering.FileFamilyLimits{DB: db, Path: lf,
				Logf: func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }}
		}
		meter.Logf = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
		if err := meter.Ledger.EnsureSchema(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "modproxy: metering ledger unavailable:", err)
			return 1
		}
	}
	p := modproxy.New(cfg, db, cipher, modproxy.Options{Meter: meter})
	defer func() { _ = p.FlushOrigins(context.Background()) }()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := p.Prepare(ctx, mode); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	srv := &http.Server{
		Addr:              net.JoinHostPort(*host, *port),
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	if sock := strings.TrimSpace(os.Getenv("MODPROXY_ADMIN_SOCKET")); sock != "" {
		if as, err := serveAdmin(sock, p); err != nil {
			fmt.Fprintln(os.Stderr, "modproxy: admin socket:", err) // the proxy itself keeps serving
		} else {
			defer as.Close()
		}
	}
	fmt.Fprintf(os.Stderr, "modproxy: listening on %s (upstream %s)\n", srv.Addr, cfg.Upstream)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "modproxy:", err)
			return 1
		}
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}
	return 0
}

// serveAdmin answers GET /active with {"active":N} (requests in flight,
// streams included) on a unix socket only the service account (0600, in
// its 0700 runtime dir) and root can open (node 1.0.40: the node update
// waits for 0 before it restarts the proxy and the gateway).
func serveAdmin(path string, p *modproxy.Proxy) (*http.Server, error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /active", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"active":%d}`, p.Active())
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.Serve(l) }()
	return s, nil
}
