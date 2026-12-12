package paymentconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/portal"
)

// Exact a7 CREATE TABLE statements for synthetic fixtures only. Runtime never DDL.
const sourceDDL = `CREATE TABLE IF NOT EXISTS operator_sale_orders(
 id TEXT PRIMARY KEY,buyer_id TEXT NOT NULL,purchase_ref TEXT NOT NULL,
 operator_id TEXT NOT NULL,instance_id TEXT NOT NULL,local_user_id TEXT NOT NULL,
 binding_id TEXT NOT NULL,binding_revision INTEGER NOT NULL,plan_revision TEXT NOT NULL,
 pricing_revision TEXT NOT NULL,amount_minor INTEGER NOT NULL,currency TEXT NOT NULL,
 contract TEXT NOT NULL,contract_hash TEXT NOT NULL,state TEXT NOT NULL,
 created INTEGER NOT NULL,checkout_expires INTEGER NOT NULL,
 UNIQUE(buyer_id,purchase_ref));
CREATE TABLE IF NOT EXISTS operator_sale_checkouts(
 order_id TEXT PRIMARY KEY,provider TEXT NOT NULL,merchant_profile TEXT NOT NULL,
 environment TEXT NOT NULL,context_hash TEXT NOT NULL,provider_ref TEXT NOT NULL,
 checkout_url TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operator_sale_receipts(
 provider TEXT NOT NULL,receipt_id TEXT NOT NULL,order_id TEXT UNIQUE NOT NULL,
 amount_minor INTEGER NOT NULL,currency TEXT NOT NULL,state TEXT NOT NULL,
 review_reason TEXT NOT NULL,created INTEGER NOT NULL,
 PRIMARY KEY(provider,receipt_id));
CREATE TABLE IF NOT EXISTS operator_cash_transactions(
 id TEXT PRIMARY KEY,kind TEXT NOT NULL,reference TEXT NOT NULL,currency TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operator_cash_entries(
 id INTEGER PRIMARY KEY,transaction_id TEXT NOT NULL,account TEXT NOT NULL,
 bucket TEXT NOT NULL,delta_minor INTEGER NOT NULL CHECK(typeof(delta_minor)='integer'),
 UNIQUE(transaction_id,account,bucket));
CREATE TABLE IF NOT EXISTS operator_entitlement_outbox(
 id TEXT PRIMARY KEY,order_id TEXT UNIQUE NOT NULL,receipt_provider TEXT NOT NULL,
 receipt_id TEXT NOT NULL,instance_id TEXT NOT NULL,local_user_id TEXT NOT NULL,
 binding_id TEXT NOT NULL,binding_revision INTEGER NOT NULL,contract_hash TEXT NOT NULL,
 payload TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operator_collection_reconciliations(
 order_id TEXT PRIMARY KEY,merchant_profile TEXT NOT NULL,environment TEXT NOT NULL,
 charge_id TEXT NOT NULL,balance_id TEXT NOT NULL,amount_minor INTEGER NOT NULL,
 fee_minor INTEGER NOT NULL,net_minor INTEGER NOT NULL,platform_fee_minor INTEGER NOT NULL,
 operator_net_minor INTEGER NOT NULL,available_on INTEGER NOT NULL,
 provider_status TEXT NOT NULL,state TEXT NOT NULL,review_reason TEXT NOT NULL,
 allocated INTEGER NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,
 UNIQUE(merchant_profile,environment,balance_id));
CREATE TABLE IF NOT EXISTS operator_collection_observations(
 id TEXT PRIMARY KEY,order_id TEXT NOT NULL,facts TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operator_grant_deliveries(
 grant_id TEXT PRIMARY KEY,order_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,
 payload_hash TEXT NOT NULL,state TEXT NOT NULL,application_ref TEXT NOT NULL,
 attempts INTEGER NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL);`

func owner(t *testing.T) *portal.Accounts {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	a, e := portal.Open(dir, portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	return a
}
func synthetic() Object {
	return Object{"enabled": true, "test": true, "operator_collection_enabled": true, "api_key": "sk_test_SYNTHETIC_PRIVATE", "webhook_secret": "whsec_SYNTHETIC_PRIVATE", "connected_account": "", "merchant_profile": "mp_SYNTHETIC_PRIVATE", "stripe_mode": "direct"}
}
func seedRaw(t *testing.T, a *portal.Accounts, plain string) {
	t.Helper()
	token, e := a.CipherEncrypt([]byte(plain))
	if e != nil {
		t.Fatal("synthetic cipher failed")
	}
	if _, e = a.DB().Exec(`INSERT INTO settings VALUES('payments',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, token); e != nil {
		t.Fatal(e)
	}
}
func seed(t *testing.T, a *portal.Accounts, cfg Object) {
	t.Helper()
	raw, e := json.Marshal(Object{"stripe": cfg})
	if e != nil {
		t.Fatal(e)
	}
	seedRaw(t, a, string(raw))
}
func makeSchema(t *testing.T, a *portal.Accounts, ddl string) {
	t.Helper()
	if _, e := a.DB().Exec(ddl); e != nil {
		t.Fatal(e)
	}
}
func tx(t *testing.T, a *portal.Accounts, fn func(*sql.Conn) error) error {
	t.Helper()
	return a.WithPaymentSettings(true, func(c *sql.Conn, _ []byte, _ bool) error { return fn(c) })
}
func TestPythonNormalizerGolden(t *testing.T) {
	raw, e := os.ReadFile("../../fixtures/paymentconfig/golden.json")
	if e != nil {
		t.Fatal(e)
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	var all Object
	if e = d.Decode(&all); e != nil {
		t.Fatal(e)
	}
	cases := all["cases"].([]any)
	if len(cases) != 26 {
		t.Fatal("source vectors changed")
	}
	for _, v := range cases {
		c := v.(map[string]any)
		t.Run(c["id"].(string), func(t *testing.T) {
			in := c["input"].(map[string]any)
			expected := c["output"].(map[string]any)
			var value any
			var e error
			switch c["op"] {
			case "provider_default":
				value = defaultProvider()
			case "provider_config":
				value, e = providerConfig(in["settings"].(map[string]any), in["provider"].(string))
			case "operator_validated":
				var snap Snapshot
				snap, e = NormalizeProvider(in["value"], in["require_credentials"] == true)
				if e == nil {
					value = snap.private()
				}
			default:
				t.Fatal("unknown oracle operation")
			}
			out := Object{"ok": e == nil}
			if e == nil {
				out["value"] = value
			} else {
				out["error_type"] = paymentprotocol.ErrorKind(e)
				out["error"] = e.Error()
			}
			a, _ := json.Marshal(out)
			b, _ := json.Marshal(expected)
			if string(a) != string(b) {
				t.Fatal("source normalization outcome differs (values redacted)")
			}
		})
	}
}
func TestReaderRealCipherRedactionAndLifetime(t *testing.T) {
	a := owner(t)
	seed(t, a, synthetic())
	r := New(a, &Options{Enabled: true})
	s, e := r.Read("stripe")
	if e != nil || !s.valid || !s.enabled || !s.collection {
		t.Fatal("real encrypted source unavailable")
	}
	for _, view := range []string{s.String(), fmt.Sprintf("%#v", s), fmt.Sprintf("%+v", s)} {
		if strings.Contains(view, "SYNTHETIC") || strings.Contains(view, "sk_test_") || strings.Contains(view, "whsec_") {
			t.Fatal("snapshot formatter leaked private values")
		}
	}
	raw, e := json.Marshal(s)
	if e != nil || strings.Contains(string(raw), "SYNTHETIC") {
		t.Fatal("snapshot JSON leaked private values")
	}
	copy := s.private()
	copy["api_key"] = "changed"
	if s.key == "changed" {
		t.Fatal("snapshot map alias")
	}
	opaque, opaqueError := s.ProtocolConfig()
	if strings.Contains(fmt.Sprintf("%#v", opaque), "SYNTHETIC") {
		t.Fatal("opaque protocol formatter leaked private config")
	}
	if e = opaqueError; e != nil {
		t.Fatal("opaque backend config unavailable")
	}
	var escaped *Transaction
	if e = r.With("stripe", false, func(t *Transaction) error { escaped = t; return nil }); e != nil {
		t.Fatal(e)
	}
	if _, e = escaped.Connection(); e == nil || escaped.Snapshot().valid {
		t.Fatal("escaped capability remained active")
	}
}
func TestReaderDefaultOFFAndLegacyAbsence(t *testing.T) {
	a := owner(t)
	r := New(a, nil)
	a.Close()
	if _, e := r.Read("stripe"); e == nil || !strings.Contains(e.Error(), "disabled") {
		t.Fatal("default-off borrowed unavailable owner")
	}
	a = owner(t)
	s, e := New(a, &Options{true}).Read("stripe")
	if e != nil || s.enabled || s.collection || s.key != "" {
		t.Fatal("true absent record not legacy default")
	}
	var n int
	if e = a.DB().QueryRow(`SELECT count(*) FROM settings`).Scan(&n); e != nil || n != 0 {
		t.Fatal("default read persisted settings")
	}
}
func TestReaderMalformedPrivateSource(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"stripe":null}`, `{"stripe":{},"stripe":{}}`, `{"stripe":{"enabled":NaN}}`, `{"stripe":{"enabled":"SYNTHETIC_PRIVATE","test":true}}`} {
		t.Run(raw, func(t *testing.T) {
			a := owner(t)
			seedRaw(t, a, raw)
			_, e := New(a, &Options{true}).Read("stripe")
			if e == nil || strings.Contains(e.Error(), "SYNTHETIC") {
				t.Fatal("malformed private source accepted or reflected")
			}
		})
	}
}
func TestCurrentFenceFreshCanonicalSource(t *testing.T) {
	a := owner(t)
	cfg := synthetic()
	seed(t, a, cfg)
	r := New(a, &Options{true})
	frozen, e := r.Read("stripe")
	if e != nil {
		t.Fatal(e)
	}
	makeSchema(t, a, sourceDDL)
	if e = r.With("stripe", true, func(t *Transaction) error { return t.RequireCurrent(frozen) }); e != nil {
		t.Fatal("same writer source refused")
	}
	if e = r.With("stripe", false, func(t *Transaction) error { return t.RequireCurrent(frozen) }); e == nil {
		t.Fatal("read transaction masqueraded as producer writer")
	}
	cfg["webhook_secret"] = "whsec_SYNTHETIC_CHANGED"
	seed(t, a, cfg)
	if e = r.With("stripe", true, func(t *Transaction) error { return t.RequireCurrent(frozen) }); e == nil {
		t.Fatal("changed webhook secret reused old snapshot")
	}
	cfg["enabled"] = false
	cfg["operator_collection_enabled"] = false
	seed(t, a, cfg)
	old, e := r.Read("stripe")
	if e != nil || old.secret == "" || old.profile == "" {
		t.Fatal("disable lost old receipt context")
	}
	if e = r.With("stripe", true, func(t *Transaction) error { return t.RequireCurrent(old) }); e == nil {
		t.Fatal("disabled collection passed producer fence")
	}
}
func TestSchemaAbsentPartialAndIndexes(t *testing.T) {
	a := owner(t)
	if e := tx(t, a, func(c *sql.Conn) error {
		tables, e := RequireMoneySchema(context.Background(), c)
		if e != nil || len(tables) != 0 {
			t.Fatal("legacy absent metadata refused")
		}
		return RequireRotationSafe(context.Background(), c)
	}); e != nil {
		t.Fatal(e)
	}
	partial := strings.Split(sourceDDL, ";")[0] + ";"
	makeSchema(t, a, partial)
	if e := tx(t, a, func(c *sql.Conn) error { _, e := RequireMoneySchema(context.Background(), c); return e }); e == nil {
		t.Fatal("partial money schema accepted")
	}
	a = owner(t)
	makeSchema(t, a, sourceDDL)
	if _, e := a.DB().Exec(`CREATE INDEX harmless_payment_lookup ON operator_sale_receipts(amount_minor)`); e != nil {
		t.Fatal(e)
	}
	if e := tx(t, a, func(c *sql.Conn) error { _, e := RequireMoneySchema(context.Background(), c); return e }); e != nil {
		t.Fatal("harmless index refused")
	}
	if _, e := a.DB().Exec(`CREATE UNIQUE INDEX invalid_payment_amount ON operator_sale_receipts(amount_minor)`); e != nil {
		t.Fatal(e)
	}
	if e := tx(t, a, func(c *sql.Conn) error { _, e := RequireMoneySchema(context.Background(), c); return e }); e == nil {
		t.Fatal("unexpected unique constraint accepted")
	}
}
func insertExposure(t *testing.T, a *portal.Accounts, table, state string) {
	t.Helper()
	models := metadata()
	model := models[table]
	cols := []string{}
	place := []string{}
	args := []any{}
	for _, name := range model.Columns {
		cols = append(cols, quote(name))
		place = append(place, "?")
		var value any = "synthetic"
		if contains(model.Integers, name) {
			value = int64(1)
		}
		if name == "state" {
			value = state
		}
		args = append(args, value)
	}
	if _, e := a.DB().Exec(`INSERT INTO `+quote(table)+`(`+strings.Join(cols, ",")+`) VALUES(`+strings.Join(place, ",")+`)`, args...); e != nil {
		t.Fatal(e)
	}
}
func TestHeldExposureNeverReleasedByDelivery(t *testing.T) {
	for name := range metadata() {
		t.Run(name, func(t *testing.T) {
			a := owner(t)
			makeSchema(t, a, sourceDDL)
			insertExposure(t, a, name, "delivered")
			if e := tx(t, a, func(c *sql.Conn) error { return RequireRotationSafe(context.Background(), c) }); e == nil {
				t.Fatal("held/orphan/delivered exposure treated as financial closure")
			}
		})
	}
	a := owner(t)
	makeSchema(t, a, sourceDDL)
	insertExposure(t, a, "operator_sale_orders", "draft")
	if e := tx(t, a, func(c *sql.Conn) error { return RequireRotationSafe(context.Background(), c) }); e != nil {
		t.Fatal("draft-only zero exposure refused", e)
	}
}

func TestReaderStripeOnlyBeforeBorrow(t *testing.T) {
	a := owner(t)
	r := New(a, &Options{Enabled: true})
	a.Close()
	called := false
	e := r.With("nowpayments", true, func(*Transaction) error { called = true; return nil })
	if e == nil || e.Error() != "Unsupported operator payment provider" || called {
		t.Fatal("unsupported provider borrowed unavailable store instead of explicit early rejection")
	}
}

// The trusted callback is not authorized to edit settings. This defensive
// counter still requires the canonical producer gate to reread its real source.
func TestCurrentFenceReReadsSameConnection(t *testing.T) {
	a := owner(t)
	cfg := synthetic()
	seed(t, a, cfg)
	makeSchema(t, a, sourceDDL)
	r := New(a, &Options{Enabled: true})
	expected, e := r.Read("stripe")
	if e != nil {
		t.Fatal(e)
	}
	sentinel := errors.New("rollback synthetic counter")
	e = r.With("stripe", true, func(tx *Transaction) error {
		c, e := tx.Connection()
		if e != nil {
			return e
		}
		cfg["merchant_profile"] = "mp_SYNTHETIC_CHANGED"
		raw, _ := json.Marshal(Object{"stripe": cfg})
		token, e := a.CipherEncrypt(raw)
		if e != nil {
			return e
		}
		if _, e = c.ExecContext(context.Background(), `UPDATE settings SET value=? WHERE name='payments'`, token); e != nil {
			return e
		}
		if e = tx.RequireCurrent(expected); e == nil {
			t.Error("cached snapshot accepted changed canonical settings on its own connection")
		}
		return sentinel
	})
	if !errors.Is(e, sentinel) {
		t.Fatal("counter did not roll back through actual callback error")
	}
	after, e := r.Read("stripe")
	if e != nil || after != expected {
		t.Fatal("counter configuration was persisted")
	}
}
