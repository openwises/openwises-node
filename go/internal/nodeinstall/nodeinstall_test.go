package nodeinstall

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/licensing"

	_ "modernc.org/sqlite"
)

type fakeClaims struct {
	calls []string
	err   error
}

func (f *fakeClaims) ClaimForOwner(owner, order, iid string) (*licensing.AuthoritySnapshot, error) {
	f.calls = append(f.calls, owner+"|"+order+"|"+iid)
	if f.err != nil {
		return nil, f.err
	}
	return &licensing.AuthoritySnapshot{Binding: licensing.Binding{OwnerID: owner, OrderID: order, LicenseID: "lic-" + order, InstanceID: iid}, Revision: 1, Status: "active"}, nil
}

func newService(t *testing.T) (*Service, *fakeClaims, *int64) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		`CREATE TABLE central_order_licenses(order_id TEXT PRIMARY KEY,license_id TEXT,owner_id TEXT,product_ref TEXT,max_instances INTEGER,entitlement_end INTEGER,revision INTEGER,context_hash TEXT)`,
		`CREATE TABLE license_authority_bindings(instance_id TEXT PRIMARY KEY,license_id TEXT,owner_id TEXT,status TEXT DEFAULT 'active',entitlement_end INTEGER DEFAULT 0)`,
		`INSERT INTO central_order_licenses VALUES('o-full','L1','alice','p',1,5000,1,''),('o-free','L2','alice','p',2,4000,1,''),('o-old','L3','bob','p',3,10,1,'')`,
		`INSERT INTO license_authority_bindings(instance_id,license_id,owner_id) VALUES('i1','L1','alice')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := int64(1000)
	fc := &fakeClaims{}
	s := &Service{DB: db, Claims: fc, Origin: "https://openwises.com", SiteID: "site-1", Zone: "openwises.com",
		ReceiptKeys: map[string]*ecdsa.PublicKey{"website-instance-v1": &key.PublicKey}, Now: func() int64 { return now }}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	return s, fc, &now
}

const iid = "0b1c2d3e-4f50-4617-8899-aabbccddeeff"

func TestIssueExchangeOnce(t *testing.T) {
	s, fc, _ := newService(t)
	code, exp, err := s.Issue("alice")
	if err != nil || !codeRe.MatchString(code) || exp != 1000+CodeTTL {
		t.Fatalf("issue: %q %d %v", code, exp, err)
	}
	var stored int
	s.DB.QueryRow(`SELECT count(*) FROM node_install_codes WHERE code_hash=?`, code).Scan(&stored)
	if stored != 0 {
		t.Fatal("code stored in clear")
	}
	raw, err := s.Exchange(code, iid)
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.calls) != 1 || fc.calls[0] != "alice|o-free|"+iid {
		t.Fatalf("claim picked the full license or wrong owner: %v", fc.calls)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	b := cfg["binding"].(map[string]any)
	if cfg["origin"] != "https://openwises.com" || cfg["site_id"] != "site-1" || cfg["node_zone"] != "openwises.com" ||
		cfg["automatic_network"] != true || b["instance_id"] != iid || b["license_id"] != "lic-o-free" || len(cfg) != 6 {
		t.Fatalf("config: %s", raw)
	}
	k := cfg["receipt_keys"].(map[string]any)["website-instance-v1"].(map[string]any)
	if k["kty"] != "EC" || k["crv"] != "P-256" || len(k["x"].(string)) != 43 || len(k["y"].(string)) != 43 {
		t.Fatalf("jwk: %v", k)
	}
	if _, err := s.Exchange(code, iid); CodeOf(err) != "invalid_code" {
		t.Fatalf("second exchange: %v", err)
	}
}

func TestIssueRefusals(t *testing.T) {
	s, _, _ := newService(t)
	for _, owner := range []string{"", "bob", "carol"} {
		if _, _, err := s.Issue(owner); CodeOf(err) != "no_license" {
			t.Fatalf("%q: %v", owner, err)
		}
	}
	// Every active license full: slots_full, not no_license.
	s.DB.Exec(`INSERT INTO license_authority_bindings(instance_id,license_id,owner_id) VALUES('i2','L2','alice'),('i3','L2','alice')`)
	if _, _, err := s.Issue("alice"); CodeOf(err) != "slots_full" {
		t.Fatalf("full: %v", err)
	}
}

func TestExchangeRefusals(t *testing.T) {
	s, fc, now := newService(t)
	code, _, _ := s.Issue("alice")
	for _, c := range [][2]string{{"owi_00", iid}, {code, "not-a-uuid"}, {code, strings.ToUpper(iid)}, {"owi_" + strings.Repeat("a", 32), iid}} {
		if _, err := s.Exchange(c[0], c[1]); CodeOf(err) != "invalid_code" {
			t.Fatalf("%v: %v", c, err)
		}
	}
	*now += CodeTTL
	if _, err := s.Exchange(code, iid); CodeOf(err) != "invalid_code" {
		t.Fatalf("expired: %v", err)
	}
	*now -= CodeTTL
	code2, _, _ := s.Issue("alice")
	fc.err = errors.New("capacity")
	if _, err := s.Exchange(code2, iid); CodeOf(err) != "claim_refused" {
		t.Fatalf("claim refusal: %v", err)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("calls: %v", fc.calls)
	}
}

func TestParseExchange(t *testing.T) {
	if _, _, err := ParseExchange(map[string]any{"code": "owi_" + strings.Repeat("0", 32), "instance_id": iid}); err != nil {
		t.Fatal(err)
	}
	for _, b := range []map[string]any{{}, {"code": "x", "instance_id": iid}, {"code": "owi_" + strings.Repeat("0", 32), "instance_id": iid, "x": 1}} {
		if _, _, err := ParseExchange(b); err == nil {
			t.Fatalf("accepted %v", b)
		}
	}
}

func TestAssetsAndCommand(t *testing.T) {
	s, _, _ := newService(t)
	if s.AssetPath(InstallerName) != "" || s.Command("owi_"+strings.Repeat("0", 32)) != "" {
		t.Fatal("served without a release dir")
	}
	dir := t.TempDir()
	s.ReleaseDir = dir
	os.WriteFile(filepath.Join(dir, "node.sh"), []byte("#!/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "openwises-node-1.2.3-linux-amd64.tar.gz"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("x"), 0o644)
	for name, want := range map[string]bool{"node.sh": true, "openwises-node-1.2.3-linux-amd64.tar.gz": true,
		"secret.txt": false, "../node.sh": false, "SHA256SUMS": false} {
		if got := s.AssetPath(name) != ""; got != want {
			t.Fatalf("%s: %v", name, got)
		}
	}
	cmd := s.Command("owi_" + strings.Repeat("0", 32))
	want := `curl -fsSLo ow-node.sh https://openwises.com/install/node.sh && echo "`

	if !strings.HasPrefix(cmd, want) || !strings.HasSuffix(cmd, `  ow-node.sh" | sha256sum -c - && sudo bash ow-node.sh owi_`+strings.Repeat("0", 32)) ||
		!strings.Contains(cmd, s.InstallerSHA256()) || len(s.InstallerSHA256()) != 64 {
		t.Fatalf("command: %s", cmd)
	}
	if s.Command("bad") != "" {
		t.Fatal("command for a bad code")
	}
}
