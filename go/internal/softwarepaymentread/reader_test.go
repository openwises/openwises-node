package softwarepaymentread

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage/storagetest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type sourceObservation struct {
	OwnerID     string                      `json:"owner_id"`
	FactID      string                      `json:"fact_id"`
	At          int64                       `json:"observed_at"`
	Tables      map[string][]map[string]any `json:"tables"`
	Fingerprint string                      `json:"source_fingerprint"`
	Expected    struct {
		Available bool   `json:"available"`
		State     string `json:"state"`
		End       *int64 `json:"fact_support_end"`
	} `json:"expected_descriptor"`
}
type sourcePacket struct {
	Metadata map[string]struct {
		SQL string `json:"sql"`
	} `json:"table_metadata"`
	Cases []struct {
		ID           string              `json:"id"`
		Observations []sourceObservation `json:"observations"`
	} `json:"cases"`
}

var tableNames = []string{"accounts", "central_payment_orders", "central_payment_receipts", "central_payment_facts", "central_license_facts", "central_payment_deliveries", "central_order_licenses"}

func packet(t *testing.T) sourcePacket {
	t.Helper()
	raw, e := os.ReadFile("../../fixtures/golden/software-recorded-payment-read/source.json")
	if e != nil {
		t.Fatal(e)
	}
	if h := fmt.Sprintf("%x", sha256.Sum256(raw)); h != "b5e08e3c2df12d99e2da9df84ad08f453b5d134e952e143f48768969706d742b" {
		t.Fatal("source bytes changed", h)
	}
	var p sourcePacket
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if e = d.Decode(&p); e != nil {
		t.Fatal(e)
	}
	if len(p.Cases) != 8 {
		t.Fatal("original source cases changed")
	}
	return p
}
func sqlVal(v any) any {
	if n, ok := v.(json.Number); ok {
		x, e := n.Int64()
		if e != nil {
			panic(e)
		}
		return x
	}
	return v
}
func seed(t *testing.T, p sourcePacket, o sourceObservation) *portal.Accounts {
	t.Helper()
	a, e := portal.Open(filepath.Join(t.TempDir(), "state"), portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	db := a.DB()
	for _, table := range tableNames {
		if table != "accounts" {
			if _, e = db.Exec(p.Metadata[table].SQL); e != nil {
				t.Fatal(e)
			}
		}
		if _, e = db.Exec(`DELETE FROM main.` + table); e != nil {
			t.Fatal(e)
		}
		rows, exists := o.Tables[table]
		if !exists || rows == nil {
			if _, e = db.Exec(`DROP TABLE main.` + table); e != nil {
				t.Fatal(e)
			}
			continue
		}
		for _, r := range rows {
			keys := []string{}
			for k := range r {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			args := []any{}
			marks := []string{}
			for _, k := range keys {
				args = append(args, sqlVal(r[k]))
				marks = append(marks, "?")
			}
			if _, e = db.Exec(`INSERT INTO main.`+table+`(`+strings.Join(keys, ",")+`) VALUES(`+strings.Join(marks, ",")+`)`, args...); e != nil {
				t.Fatal(e)
			}
		}
	}
	return a
}
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	all := map[string][]map[string]any{}
	for _, table := range tableNames {
		rows, e := db.Query(`SELECT * FROM main.` + table + ` ORDER BY 1`)
		if e != nil {
			all[table] = nil
			continue
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			v := make([]any, len(cols))
			d := make([]any, len(cols))
			for i := range v {
				d[i] = &v[i]
			}
			if e = rows.Scan(d...); e != nil {
				t.Fatal(e)
			}
			r := map[string]any{}
			for i, k := range cols {
				r[k] = v[i]
			}
			all[table] = append(all[table], r)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
	}
	raw, e := json.Marshal(all)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}
func TestOriginalRecordedStates(t *testing.T) {
	p := packet(t)
	total := 0
	for _, c := range p.Cases {
		for i, o := range c.Observations {
			t.Run(fmt.Sprintf("%s/%d", c.ID, i), func(t *testing.T) {
				total++
				a := seed(t, p, o)
				before := dump(t, a.DB())
				r := New(a, &Options{Enabled: true})
				s, e := r.ReadRecordedFact(o.OwnerID, o.FactID, o.At)
				if o.Expected.Available {
					if e != nil || !s.Available() {
						t.Fatal(e)
					}
					f := s.Fields()
					if f.State != o.Expected.State || f.FactSupportedEnd != *o.Expected.End || f.Fingerprint != o.Fingerprint {
						t.Fatalf("descriptor mismatch: %+v", f)
					}
					if f.AuthorizesCheckout || f.QualifiesC || f.ApprovesSoftwareRights || f.ProviderFresh || f.HistoricalOfferReconstructed {
						t.Fatal("descriptive read gained authority")
					}
					if c.ID == "older_fact_after_renewal" && f.CurrentLicenseEnd <= f.FactSupportedEnd {
						t.Fatal("renewal test did not include distinct end")
					}
					changed := f
					changed.FactID = "changed"
					if reflect.DeepEqual(changed, s.Fields()) {
						t.Fatal("snapshot fields aliased")
					}
				} else if !errors.Is(e, ErrUnavailable) || s.Available() {
					t.Fatal("incomplete source accepted", e)
				}
				if after := dump(t, a.DB()); after != before {
					t.Fatal("read changed source")
				}
			})
		}
	}
	if total != 9 {
		t.Fatal(total)
	}
}
func TestDefaultOffAndProfile(t *testing.T) {
	r := New(nil, nil)
	if _, e := r.ReadRecordedFact("buyer", "fact", 1); !errors.Is(e, ErrDisabled) {
		t.Fatal(e)
	}
	a, e := portal.Open(filepath.Join(t.TempDir(), "closed"), portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	a.Close()
	for _, opt := range []*Options{nil, {}, {Enabled: false}} {
		if _, e = New(a, opt).ReadRecordedFact("buyer", "fact", 1); !errors.Is(e, ErrDisabled) {
			t.Fatal(e)
		}
	}
	admin, e := portal.Open(filepath.Join(t.TempDir(), "admin"), portal.PlaneAdmin, portal.AdminOrigin)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close()
	if _, e = New(admin, &Options{Enabled: true}).ReadRecordedFact("buyer", "fact", 1); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e = New(nil, &Options{Enabled: true}).ReadRecordedFact("buyer", "fact", 1); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e = New(a, &Options{Enabled: true}).ReadRecordedFact("", "fact", 1); !errors.Is(e, ErrInvalidSelector) {
		t.Fatal(e)
	}
}
func TestRecordedChainCorruptionAndTime(t *testing.T) {
	storagetest.SQLiteOnly(t, "stores a value of the wrong storage class to prove the reader rejects it; PostgreSQL column types reject such a write outright")
	p := packet(t)
	o := p.Cases[0].Observations[0]
	tests := []struct{ name, sql string }{
		{"wrong_receipt", "UPDATE central_payment_receipts SET state='review'"},
		{"missing_ack", "DELETE FROM central_payment_deliveries"},
		{"wrong_ack", "UPDATE central_payment_deliveries SET license_id='foreign'"},
		{"wrong_application", "UPDATE central_license_facts SET receipt_id='foreign'"},
		{"bad_context", "UPDATE central_payment_orders SET provider_account='mp_OTHER'"},
		{"text_integer", "UPDATE central_payment_facts SET days='notaninteger'"},
		{"buyer_disabled", "UPDATE accounts SET disabled=1 WHERE role='buyer'"},
		{"buyer_unverified", "UPDATE accounts SET verified=0 WHERE role='buyer'"},
		{"future_delivery", "UPDATE central_payment_deliveries SET delivered=1800000001"},
		{"shorter_license", "UPDATE central_order_licenses SET entitlement_end=1800000001"},
		{"extra_column", "ALTER TABLE central_payment_facts ADD COLUMN extra TEXT"},
		{"hidden_column", "ALTER TABLE central_payment_facts ADD COLUMN generated TEXT GENERATED ALWAYS AS ('changed') VIRTUAL"},
		{"view_source", "ALTER TABLE central_payment_facts RENAME TO oldfacts;CREATE VIEW central_payment_facts AS SELECT * FROM oldfacts"},
		{"lost_unique", "ALTER TABLE central_license_facts RENAME TO oldapplied;CREATE TABLE central_license_facts AS SELECT * FROM oldapplied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := seed(t, p, o)
			if _, e := a.DB().Exec(tt.sql); e != nil {
				t.Fatal(e)
			}
			s, e := New(a, &Options{Enabled: true}).ReadRecordedFact(o.OwnerID, o.FactID, o.At)
			if !errors.Is(e, ErrUnavailable) || s.Available() {
				t.Fatal("bad chain accepted", e)
			}
		})
	}
	t.Run("expiry_equality", func(t *testing.T) {
		a := seed(t, p, o)
		s, e := New(a, &Options{Enabled: true}).ReadRecordedFact(o.OwnerID, o.FactID, *o.Expected.End)
		if e != nil || s.Fields().State != "expired_recorded_support" {
			t.Fatal(e, s.Fields())
		}
	})
	t.Run("refunded_before_expiry", func(t *testing.T) {
		a := seed(t, p, o)
		if _, e := a.DB().Exec(`UPDATE central_payment_orders SET state='refunded'`); e != nil {
			t.Fatal(e)
		}
		s, e := New(a, &Options{Enabled: true}).ReadRecordedFact(o.OwnerID, o.FactID, *o.Expected.End)
		if e != nil || s.Fields().State != "refunded" {
			t.Fatal(e, s.Fields())
		}
	})
}
func TestPythonFingerprintUnicode(t *testing.T) {
	f := map[string]any{"owner_id": "buyer", "order_id": "order", "product_ref": "套餐😀<&>\u2028", "receipt_provider": "stripe", "receipt_id": "invoice:one", "amount": int64(1900), "currency": "usd", "period_end": int64(0), "days": int64(30), "max_instances": int64(1), "created": int64(1000), "context_hash": strings.Repeat("a", 64)}
	if got := fingerprint(f); got != "7dd7ab66c95061995bcdbe71d141dcbeb4847de2174905c481d9e48f76f64653" {
		t.Fatal(got)
	}
}

func TestSnapshotFormattingRedactsRecordedReferences(t *testing.T) {
	p := packet(t)
	o := p.Cases[0].Observations[0]
	a := seed(t, p, o)
	s, e := New(a, &Options{Enabled: true}).ReadRecordedFact(o.OwnerID, o.FactID, o.At)
	if e != nil {
		t.Fatal(e)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		got := fmt.Sprintf(format, s)
		if got != "RecordedSoftwarePayment(redacted)" {
			t.Fatalf("implicit snapshot formatting must be static: %s", format)
		}
		for _, reference := range []string{s.Fields().OwnerID, s.Fields().FactID, s.Fields().ReceiptID, s.Fields().LicenseID} {
			if strings.Contains(got, reference) {
				t.Fatal("implicit formatting exposed stored reference")
			}
		}
	}
}
