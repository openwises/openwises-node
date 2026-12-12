package paymentoffers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage/storagetest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type obj = map[string]any

func object(v any) obj  { x, _ := v.(map[string]any); return x }
func array(v any) []any { x, _ := v.([]any); return x }
func txt(v any) string  { s, _ := v.(string); return s }
func fixture(t *testing.T) obj {
	t.Helper()
	raw, e := os.ReadFile("../../fixtures/golden/operator-canonical-offers/source.json")
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != "b9e85c44d186cb3e925efaa88d65c6a3b8c3ff6d30dfb8b4f287a3ecbcf51124" {
		t.Fatal("original source oracle bytes changed")
	}
	d, e := paymentprotocol.ParseStrictObject(raw)
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func value(v any) any {
	if n, ok := v.(json.Number); ok {
		if i, e := n.Int64(); e == nil {
			return i
		}
		if f, e := n.Float64(); e == nil {
			return f
		}
	}
	return v
}
func owner(t *testing.T, all, c obj) *portal.Accounts {
	t.Helper()
	a, e := portal.Open(filepath.Join(t.TempDir(), "state"), portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	if _, e = a.DB().Exec(txt(all["table_sql"])); e != nil {
		t.Fatal(e)
	}
	for _, r := range array(object(c["input"])["rows"]) {
		row := object(r)
		cols, marks := []string{}, []string{}
		args := []any{}
		for _, m := range array(all["table_info"]) {
			name := txt(object(m)["name"])
			cols = append(cols, name)
			marks = append(marks, "?")
			args = append(args, value(row[name]))
		}
		if _, e = a.DB().Exec("INSERT INTO central_payment_offers("+strings.Join(cols, ",")+") VALUES("+strings.Join(marks, ",")+")", args...); e != nil {
			t.Fatal(e)
		}
	}
	return a
}
func caseByID(t *testing.T, d obj, id string) obj {
	for _, v := range array(d["cases"]) {
		c := object(v)
		if c["id"] == id {
			return c
		}
	}
	t.Fatal("source case missing", id)
	return nil
}
func tableState(t *testing.T, a *portal.Accounts) string {
	t.Helper()
	rs, e := a.DB().Query("SELECT id,product_ref,name,amount,currency,kind,interval,days,max_instances,enabled,interval_count FROM main.central_payment_offers ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	defer rs.Close()
	rows := []any{}
	for rs.Next() {
		v := make([]any, 11)
		p := make([]any, 11)
		for i := range v {
			p[i] = &v[i]
		}
		if e = rs.Scan(p...); e != nil {
			t.Fatal(e)
		}
		rows = append(rows, v)
	}
	if e = rs.Err(); e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(rows)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func TestActualSourceCanonicalOfferObservations(t *testing.T) {
	storagetest.SQLiteOnly(t, "tampers with SQLite dynamic typing/generated columns to prove the reader refuses them; PostgreSQL column types reject such values at write time")
	d := fixture(t)
	if len(array(d["cases"])) != 23 {
		t.Fatal("source observation count changed")
	}
	for _, v := range array(d["cases"]) {
		c := object(v)
		t.Run(txt(c["id"]), func(t *testing.T) {
			a := owner(t, d, c)
			before := tableState(t, a)
			r, e := New(a, &Options{Enabled: true})
			if e != nil {
				t.Fatal(e)
			}
			s, e := r.Read(txt(object(c["input"])["id"]))
			switch c["expected_reader"] {
			case "snapshot":
				if e != nil {
					t.Fatal(e)
				}
				source := object(c["source"])
				if string(s.RawCanonicalBytes()) != txt(source["canonical_raw"]) || s.Revision() != source["revision"] || s.SourceState() != SourceCanonicalStored {
					t.Fatal("source SQLite canonical bytes/revision differ")
				}
				proof := object(source["checkout_hash_proof"])
				if len(proof) > 0 && s.Revision() != proof["actual_checkout_stored_offer_revision"] {
					t.Fatal("actual source checkout hash differs")
				}
			case "not_found":
				if !errors.Is(e, ErrNotFound) || s.SourceState() != SourceUnavailable {
					t.Fatal("canonical absent row not distinct from unavailable", e)
				}
			case "unavailable":
				if !errors.Is(e, ErrUnavailable) || s.SourceState() != SourceUnavailable {
					t.Fatal("explicit strict-delta corrupted/permissive source was accepted", e)
				}
			default:
				t.Fatal("unknown fixture expectation")
			}
			if before != tableState(t, a) {
				t.Fatal("reader changed original source rows")
			}
		})
	}
}
func TestUnavailableVersusSupportedMissingAndDefensiveCopies(t *testing.T) {
	d := fixture(t)
	c := caseByID(t, d, "once_usd")
	a := owner(t, d, c)
	r, _ := New(a, &Options{Enabled: true})
	s, e := r.Read("offer-source")
	if e != nil {
		t.Fatal(e)
	}
	raw := s.RawCanonicalBytes()
	original := string(raw)
	raw[0] = '!'
	f := s.Fields()
	f.Amount = 99
	if string(s.RawCanonicalBytes()) != original || s.Fields().Amount != 1900 {
		t.Fatal("caller changed original private snapshot")
	}
	if _, e = r.Read("confirmed-absent"); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if _, e = a.DB().Exec("DROP TABLE central_payment_offers"); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Read("confirmed-absent"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing source became NotFound", e)
	}
}
func TestDefaultOFFAndClosedSourceNoDDL(t *testing.T) {
	a, e := portal.Open(filepath.Join(t.TempDir(), "state"), portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	r, e := New(a, nil)
	if e != nil {
		t.Fatal(e)
	}
	var before, after int
	a.DB().QueryRow("SELECT count(*) FROM main.sqlite_master WHERE type='table'").Scan(&before)
	if _, e = r.Read("offer-source"); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	a.DB().QueryRow("SELECT count(*) FROM main.sqlite_master WHERE type='table'").Scan(&after)
	if before != after {
		t.Fatal("default reader created schema")
	}
	a.Close()
	if _, e = r.Read("offer-source"); !errors.Is(e, ErrUnavailable) || !strings.Contains(e.Error(), "disabled") {
		t.Fatal("OFF borrowed closed DB", e)
	}
}
func TestSchemaAndStoredTypeErrorsDoNotBecomeMissing(t *testing.T) {
	storagetest.SQLiteOnly(t, "tampers with SQLite dynamic typing/generated columns to prove the reader refuses them; PostgreSQL column types reject such values at write time")
	for _, kind := range []string{"partial", "extra", "generated_extra", "blob_name", "view"} {
		t.Run(kind, func(t *testing.T) {
			d := fixture(t)
			a := owner(t, d, caseByID(t, d, "once_usd"))
			var e error
			switch kind {
			case "partial":
				_, e = a.DB().Exec("ALTER TABLE central_payment_offers DROP COLUMN interval_count")
			case "extra":
				_, e = a.DB().Exec("ALTER TABLE central_payment_offers ADD COLUMN unsupported TEXT")
			case "generated_extra":
				_, e = a.DB().Exec("ALTER TABLE central_payment_offers ADD COLUMN source_extra TEXT GENERATED ALWAYS AS ('unsupported') VIRTUAL")
			case "blob_name":
				_, e = a.DB().Exec("UPDATE central_payment_offers SET name=CAST(name AS BLOB)")
			case "view":
				_, e = a.DB().Exec("ALTER TABLE central_payment_offers RENAME TO old_offers")
				if e == nil {
					_, e = a.DB().Exec("CREATE VIEW central_payment_offers AS SELECT * FROM old_offers")
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			r, _ := New(a, &Options{Enabled: true})
			if _, e = r.Read("offer-source"); !errors.Is(e, ErrUnavailable) {
				t.Fatal("unsupported canonical source accepted", e)
			}
		})
	}
}
