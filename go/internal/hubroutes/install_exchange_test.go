package hubroutes

// One-command node installer: POST /instance/v1/install-config trades a
// single-use install code for the agent config without DPoP; off (404)
// without the service; malformed bodies, used codes and refused claims
// are fixed error objects.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/licensing"
	"openwises/platform/internal/nodeinstall"

	_ "modernc.org/sqlite"
)

type exClaims struct{ fail bool }

func (c *exClaims) ClaimForOwner(owner, order, iid string) (*licensing.AuthoritySnapshot, error) {
	if c.fail {
		return nil, errors.New("capacity")
	}
	return &licensing.AuthoritySnapshot{Binding: licensing.Binding{OwnerID: owner, OrderID: order, LicenseID: "L", InstanceID: iid}}, nil
}

func TestInstallExchangeRoute(t *testing.T) {
	jsonCT := map[string]string{"Content-Type": "application/json"}
	const iid = "0b1c2d3e-4f50-4617-8899-aabbccddeeff"
	off := &Runtime{Fallback: fallbackMarker(), Enabled: true, Service: testService(t),
		Peer: func(r *http.Request) (string, error) { return "203.0.113.7", nil }, OwnerHandle: func(r *http.Request) string { return "" }}
	if rec := doReq(t, off, http.MethodPost, nodeinstall.ExchangePath, `{"code":"owi_`+strings.Repeat("0", 32)+`","instance_id":"`+iid+`"}`, jsonCT); rec.Code != 404 {
		t.Fatalf("off: %d", rec.Code)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE central_order_licenses(order_id TEXT PRIMARY KEY,license_id TEXT,owner_id TEXT,product_ref TEXT,max_instances INTEGER,entitlement_end INTEGER,revision INTEGER,context_hash TEXT)`,
		`CREATE TABLE license_authority_bindings(instance_id TEXT PRIMARY KEY,license_id TEXT,owner_id TEXT,status TEXT DEFAULT 'active',entitlement_end INTEGER DEFAULT 0)`,
		`INSERT INTO central_order_licenses VALUES('o1','L','alice','p',3,9999999999,1,'')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	claims := &exClaims{}
	svc := &nodeinstall.Service{DB: db, Claims: claims, Origin: "https://openwises.com", SiteID: "s", Zone: "openwises.com",
		ReceiptKeys: map[string]*ecdsa.PublicKey{"website-instance-v1": &key.PublicKey}, Now: func() int64 { return 100 }}
	if err := svc.Initialize(); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{Fallback: fallbackMarker(), Enabled: true, Service: testService(t), Install: svc,
		Peer: func(r *http.Request) (string, error) { return "203.0.113.7", nil }, OwnerHandle: func(r *http.Request) string { return "" }}
	code, _, err := svc.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"code":"` + code + `","instance_id":"` + iid + `"}`
	rec := doReq(t, rt, http.MethodPost, nodeinstall.ExchangePath, body, jsonCT)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"instance_id":"`+iid+`"`) || !strings.Contains(rec.Body.String(), `"receipt_keys":{"website-instance-v1":{`) ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, rt, http.MethodPost, nodeinstall.ExchangePath, body, jsonCT); rec.Code != 403 || rec.Body.String() != `{"error":"invalid_code"}` {
		t.Fatalf("reuse: %d %s", rec.Code, rec.Body.String())
	}
	claims.fail = true
	code2, _, _ := svc.Issue("alice")
	if rec := doReq(t, rt, http.MethodPost, nodeinstall.ExchangePath, `{"code":"`+code2+`","instance_id":"`+iid+`"}`, jsonCT); rec.Code != 403 || rec.Body.String() != `{"error":"claim_refused"}` {
		t.Fatalf("claim refused: %d %s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{`{"code":"x","instance_id":"` + iid + `"}`, `{"code":"` + code + `"}`, `[]`} {
		if rec := doReq(t, rt, http.MethodPost, nodeinstall.ExchangePath, bad, jsonCT); rec.Code != 400 || rec.Body.String() != `{"error":"invalid_request"}` {
			t.Fatalf("%s: %d %s", bad, rec.Code, rec.Body.String())
		}
	}
	if rec := doReq(t, rt, http.MethodPost, nodeinstall.ExchangePath+"?x=1", body, jsonCT); rec.Code != 400 {
		t.Fatalf("query: %d", rec.Code)
	}
	denied := &Runtime{Fallback: fallbackMarker(), Enabled: true, Service: testService(t), Install: svc,
		Peer: func(r *http.Request) (string, error) { return "", errors.New("x") }, OwnerHandle: func(r *http.Request) string { return "" }}
	if rec := doReq(t, denied, http.MethodPost, nodeinstall.ExchangePath, body, jsonCT); rec.Code == 200 {
		t.Fatal("untrusted peer accepted")
	}
}
