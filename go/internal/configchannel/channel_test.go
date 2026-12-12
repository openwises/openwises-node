package configchannel_test

// Native channel checks the Python golden does not cover (the
// directory data path predates a schema skew in the fixture's
// Python snapshot, and the framing edges are transport-local):
// directory dispatch happy path and stale-write conflict — both
// direct and over the wire — server construction guards, and
// frame-level failures.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/imcenter"
	"openwises/platform/internal/portal"
)

type fixture struct {
	a        *portal.Accounts
	port     acctPort
	business *adminpages.BusinessReader
	uid      int
	dir      string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	a, err := portal.Open(root, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	a.Clock = func() int64 { return 2_000_000_000 }
	port := acctPort{a}
	dirSvc, err := directory.NewDirectory(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := imcenter.NewSupportChat(port, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB().Exec(`INSERT INTO accounts VALUES('u_alice','alice@example.com','x','buyer',1,0,1999910000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB().Exec(`INSERT INTO partner_sites(id,owner,domain,country,city,city_en,plan,featured,enabled,deployed,updated) VALUES('site1','u_alice','hanoi.example.com','VN','河内','Hanoi','',0,1,1,1999900000)`); err != nil {
		t.Fatal(err)
	}
	business, err := adminpages.NewBusinessReader(port, dirSvc, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgmt, err := imcenter.NewSupportManagement(port)
	if err != nil {
		t.Fatal(err)
	}
	business.SupportManagement = mgmt
	sockDir := t.TempDir()
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &fixture{a: a, port: port, business: business, uid: os.Getuid(), dir: sockDir}
}

func (f *fixture) serve(t *testing.T, name string, allowed int) (*configchannel.Server, string) {
	t.Helper()
	path := filepath.Join(f.dir, name)
	srv, err := configchannel.NewServer(path, f.a, f.business, f.port, allowed)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	return srv, path
}

func TestDirectoryDispatchAndWireConflict(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	listReq := map[string]any{"operation": "directory.list", "actor": "u_root",
		"payload": map[string]any{"offset": int64(0), "limit": int64(25)}}
	page, err := configchannel.Dispatch(ctx, f.a, f.business, f.port, listReq)
	if err != nil {
		t.Fatal(err)
	}
	rows, ok := page["rows"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("directory list: %v", page)
	}
	row, ok := rows[0].(map[string]any)
	if !ok {
		t.Fatalf("row shape: %T", rows[0])
	}
	savePayload := map[string]any{"expected": row, "city": "Hanoi City", "plan": "Max", "featured": int64(1)}
	saved, err := configchannel.Dispatch(ctx, f.a, f.business, f.port,
		map[string]any{"operation": "directory.save", "actor": "u_root", "payload": savePayload})
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 1 || saved["saved"] != true {
		t.Fatalf("directory save: %v", saved)
	}
	// The same expected snapshot is now stale, directly and on
	// the wire (where it must arrive as the typed conflict).
	_, err = configchannel.Dispatch(ctx, f.a, f.business, f.port,
		map[string]any{"operation": "directory.save", "actor": "u_root", "payload": savePayload})
	var conflict *adminpages.DirectoryConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("stale dispatch: %v", err)
	}
	_, path := f.serve(t, "config.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	_, err = transport.Request(ctx, "directory.save", savePayload, "u_root")
	if !errors.As(err, &conflict) {
		t.Fatalf("stale wire: %v", err)
	}
	// And a fresh read over the wire shows the saved values.
	page2, err := transport.Request(ctx, "directory.list",
		map[string]any{"offset": int64(0), "limit": int64(25)}, "u_root")
	if err != nil {
		t.Fatal(err)
	}
	rows2, _ := page2["rows"].([]any)
	if len(rows2) != 1 || rows2[0].(map[string]any)["city"] != "Hanoi City" {
		t.Fatalf("wire list after save: %v", page2)
	}
}

func TestServerConstructionGuards(t *testing.T) {
	f := newFixture(t)
	public := t.TempDir() // 0755: not private
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := configchannel.NewServer(filepath.Join(public, "s.sock"), f.a, f.business, f.port, f.uid); err == nil ||
		!strings.Contains(err.Error(), "Private runtime directory required") {
		t.Fatalf("public dir: %v", err)
	}
	existing := filepath.Join(f.dir, "taken.sock")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := configchannel.NewServer(existing, f.a, f.business, f.port, f.uid); err == nil ||
		!strings.Contains(err.Error(), "Configuration socket already exists") {
		t.Fatalf("existing socket: %v", err)
	}
}

func TestTransportFraming(t *testing.T) {
	f := newFixture(t)
	_, path := f.serve(t, "config.sock", f.uid)
	ctx := context.Background()
	transport := configchannel.NewUnixTransport(path, f.uid)

	// Oversized request frame fails client-side.
	_, err := transport.Request(ctx, "auth.save",
		map[string]any{"mail_from": strings.Repeat("a", 70000)}, "u_root")
	if err == nil || !strings.Contains(err.Error(), "Configuration message too large") {
		t.Fatalf("oversized: %v", err)
	}

	// Garbage and extra-data frames get a bare {"ok":false}.
	for _, raw := range []string{"not json\n", "{\"a\":1}\n{\"b\":2}\n"} {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		var resp map[string]any
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatal(err)
		}
		if resp["ok"] != false || len(resp) != 1 {
			t.Fatalf("frame %q: response %v", raw, resp)
		}
	}
}
