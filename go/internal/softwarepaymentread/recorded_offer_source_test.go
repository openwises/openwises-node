package softwarepaymentread

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"openwises/platform/internal/storage/storagetest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

const recordedProjectionSHA = "5e241e0f69c033d77fa86cc8b2d7907d1106a764157447ee0f063ba671e0ee70"

type offerProjection struct {
	SourceCase  string `json:"source_case"`
	Observation int    `json:"observation"`
	Owner       string `json:"owner_id"`
	Fact        string `json:"fact_id"`
	At          int64  `json:"observed_at"`
	Expected    struct {
		Available bool   `json:"available"`
		State     string `json:"state"`
		Offer     string `json:"recorded_offer_id"`
		Interval  string `json:"recorded_interval"`
		Count     int64  `json:"recorded_interval_count"`
	} `json:"expected"`
}

func recordedProjection(t *testing.T) []offerProjection {
	t.Helper()
	b, e := os.ReadFile("testdata/recorded-offer-source.json")
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != recordedProjectionSHA {
		t.Fatal("projection bytes changed")
	}
	var p struct {
		Original string            `json:"original_source_sha256"`
		Cases    []offerProjection `json:"cases"`
	}
	if e = json.Unmarshal(b, &p); e != nil {
		t.Fatal(e)
	}
	if p.Original != "b5e08e3c2df12d99e2da9df84ad08f453b5d134e952e143f48768969706d742b" || len(p.Cases) != 9 {
		t.Fatal("source provenance changed")
	}
	return p.Cases
}
func recordedObservation(t *testing.T, p sourcePacket, name string, i int) sourceObservation {
	t.Helper()
	for _, c := range p.Cases {
		if c.ID == name {
			return c.Observations[i]
		}
	}
	t.Fatal("original case missing", name)
	return sourceObservation{}
}
func recordedAnnual(t *testing.T) (*portal.Accounts, sourceObservation) {
	t.Helper()
	p := packet(t)
	o := recordedObservation(t, p, "annual_applied", 0)
	return seed(t, p, o), o
}
func noRecordedAuthority(t *testing.T, f RecordedOfferSourceFields) {
	t.Helper()
	p := f.Payment
	if p.AuthorizesCheckout || p.QualifiesC || p.ApprovesSoftwareRights || p.ProviderFresh || p.HistoricalOfferReconstructed {
		t.Fatal("DATA became authority")
	}
}
func TestRecordedOfferSourceOriginalProjections(t *testing.T) {
	p := packet(t)
	for _, x := range recordedProjection(t) {
		t.Run(fmt.Sprintf("%s/%d", x.SourceCase, x.Observation), func(t *testing.T) {
			o := recordedObservation(t, p, x.SourceCase, x.Observation)
			a := seed(t, p, o)
			before := dump(t, a.DB())
			r := New(a, &Options{Enabled: true})
			got, e := r.ReadRecordedOfferSource(x.Owner, x.Fact, x.At)
			if dump(t, a.DB()) != before {
				t.Fatal("new reader changed original seven tables")
			}
			if !x.Expected.Available {
				if !errors.Is(e, ErrUnavailable) || got.Available() || !reflect.DeepEqual(got.Fields(), RecordedOfferSourceFields{}) {
					t.Fatal("missing/corrupt source not zero Unavailable", e)
				}
				return
			}
			if e != nil || !got.Available() {
				t.Fatal(e)
			}
			f := got.Fields()
			if f.RecordedOfferID != x.Expected.Offer || f.RecordedInterval != x.Expected.Interval || f.RecordedIntervalCount != x.Expected.Count || f.Payment.State != x.Expected.State || f.Payment.FactSupportedEnd != *o.Expected.End || f.Payment.SupportedUntil != *o.Expected.End || f.Payment.Fingerprint != o.Fingerprint {
				t.Fatal("recorded projection mismatch")
			}
			noRecordedAuthority(t, f)
			if x.SourceCase == "older_fact_after_renewal" && f.Payment.CurrentLicenseEnd <= f.Payment.SupportedUntil {
				t.Fatal("fixture no longer exercises older fact/newer license")
			}
		})
	}
}
func TestRecordedOfferSourceControls(t *testing.T) {
	storagetest.SQLiteOnly(t, "stores a value of the wrong storage class to prove the reader rejects it; PostgreSQL column types reject such a write outright")
	t.Run("OFF_before_closed_database_or_selector", func(t *testing.T) {
		a, o := recordedAnnual(t)
		a.Close()
		for _, r := range []*Reader{nil, New(nil, nil), New(a, nil)} {
			v, e := r.ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
			if !errors.Is(e, ErrDisabled) || v.Available() || !reflect.DeepEqual(v.Fields(), RecordedOfferSourceFields{}) {
				t.Fatal(e)
			}
		}
		if _, e := New(nil, &Options{Enabled: true}).ReadRecordedOfferSource("", o.FactID, o.At); !errors.Is(e, ErrInvalidSelector) {
			t.Fatal(e)
		}
	})
	t.Run("copy_static_value_pointer_formats_and_flags", func(t *testing.T) {
		a, o := recordedAnnual(t)
		got, e := New(a, &Options{Enabled: true}).ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
		if e != nil {
			t.Fatal(e)
		}
		f := got.Fields()
		want := f
		f.RecordedOfferID = "CHANGED"
		f.Payment.State = "CHANGED"
		f.Payment.QualifiesC = true
		if got.Fields() != want {
			t.Fatal("mutable source")
		}
		noRecordedAuthority(t, got.Fields())
		for _, v := range []any{got, &got} {
			b, e := json.Marshal(v)
			if e != nil {
				t.Fatal(e)
			}
			for _, s := range []string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), string(b)} {
				for _, id := range []string{want.RecordedOfferID, want.Payment.FactID, want.Payment.OwnerID, want.Payment.ProductRef, want.Payment.ContextHash} {
					if id != "" && strings.Contains(s, id) {
						t.Fatal("implicit source format exposed reference")
					}
				}
			}
		}
	})
	t.Run("actual_SQL_offer_fields_type_failures", func(t *testing.T) {
		for _, q := range []string{"UPDATE central_payment_orders SET offer_id=CAST(offer_id AS BLOB)", "UPDATE central_payment_orders SET interval=CAST(interval AS BLOB)", "UPDATE central_payment_orders SET interval_count=1.5"} {
			a, o := recordedAnnual(t)
			if _, e := a.DB().Exec(q); e != nil {
				t.Fatal(e)
			}
			before := dump(t, a.DB())
			v, e := New(a, &Options{Enabled: true}).ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
			if !errors.Is(e, ErrUnavailable) || v.Available() || !reflect.DeepEqual(v.Fields(), RecordedOfferSourceFields{}) || dump(t, a.DB()) != before {
				t.Fatal("bad stored type accepted or changed", e)
			}
		}
	})
	t.Run("current_buyer_disabled_unverified_wrong_role", func(t *testing.T) {
		for _, q := range []string{"UPDATE accounts SET disabled=1", "UPDATE accounts SET verified=0", "UPDATE accounts SET role='admin'"} {
			a, o := recordedAnnual(t)
			if _, e := a.DB().Exec(q); e != nil {
				t.Fatal(e)
			}
			before := dump(t, a.DB())
			v, e := New(a, &Options{Enabled: true}).ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
			if !errors.Is(e, ErrUnavailable) || v.Available() || dump(t, a.DB()) != before {
				t.Fatal("bad buyer accepted or changed", e)
			}
		}
	})
	t.Run("editable_offer_changes_do_not_reconstruct_history", func(t *testing.T) {
		a, o := recordedAnnual(t)
		r := New(a, &Options{Enabled: true})
		old, e := r.ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile("../../fixtures/golden/operator-canonical-offers/source.json")
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != "b9e85c44d186cb3e925efaa88d65c6a3b8c3ff6d30dfb8b4f287a3ecbcf51124" {
			t.Fatal("canonical source changed")
		}
		var schema struct {
			SQL string `json:"table_sql"`
		}
		if e = json.Unmarshal(raw, &schema); e != nil {
			t.Fatal(e)
		}
		if _, e = a.DB().Exec(schema.SQL); e != nil {
			t.Fatal(e)
		}
		if _, e = a.DB().Exec("INSERT INTO central_payment_offers VALUES(?,?,?,?,?,?,?,?,?,?,?)", old.Fields().RecordedOfferID, "other-product", "Changed editable offer", 999, "eur", "once", "", 1, 1, 0, 1); e != nil {
			t.Fatal(e)
		}
		before := dump(t, a.DB())
		got, e := r.ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
		if e != nil || got.Fields() != old.Fields() || dump(t, a.DB()) != before {
			t.Fatal("editable offer repriced source", e)
		}
		if _, e = a.DB().Exec("DROP TABLE central_payment_offers"); e != nil {
			t.Fatal(e)
		}
		got, e = r.ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
		if e != nil || got.Fields() != old.Fields() {
			t.Fatal("history required current offer", e)
		}
	})
	t.Run("recorded_month_terms_are_DATA_not_verified_provider_or_C", func(t *testing.T) {
		a, o := recordedAnnual(t)
		if _, e := a.DB().Exec("UPDATE central_payment_orders SET interval='month',interval_count=3"); e != nil {
			t.Fatal(e)
		}
		before := dump(t, a.DB())
		v, e := New(a, &Options{Enabled: true}).ReadRecordedOfferSource(o.OwnerID, o.FactID, o.At)
		if e != nil || v.Fields().RecordedInterval != "month" || v.Fields().RecordedIntervalCount != 3 || dump(t, a.DB()) != before {
			t.Fatal(e)
		}
		noRecordedAuthority(t, v.Fields()) // NEW SQL data vector, not original provider-month oracle.
	})
	t.Run("real_admin_plane_not_customer_source", func(t *testing.T) {
		a, e := portal.Open(filepath.Join(t.TempDir(), "admin"), portal.PlaneAdmin, portal.AdminOrigin)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		v, e := New(a, &Options{Enabled: true}).ReadRecordedOfferSource("owner", "fact", 1000)
		if !errors.Is(e, ErrUnavailable) || v.Available() {
			t.Fatal(e)
		}
	})
}
func TestRecordedOfferSourceSingleSnapshotStructure(t *testing.T) {
	f, e := parser.ParseFile(token.NewFileSet(), "recorded_offer_source.go", nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	bridges, validations, other := 0, 0, 0
	for _, d := range f.Decls {
		n, ok := d.(*ast.FuncDecl)
		if !ok || n.Name.Name != "ReadRecordedOfferSource" {
			continue
		}
		ast.Inspect(n.Body, func(node ast.Node) bool {
			c, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch x := c.Fun.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "ReadSoftwarePaymentRows" {
					bridges++
				}
				if x.Sel.Name == "ReadRecordedFact" || x.Sel.Name == "QueryContext" || x.Sel.Name == "ExecContext" {
					other++
				}
			case *ast.Ident:
				if x.Name == "validate" {
					validations++
					if len(c.Args) == 0 {
						t.Fatal("validation lost rowset")
					}
					id, ok := c.Args[0].(*ast.Ident)
					if !ok || id.Name != "rows" {
						t.Fatal("validation uses different rowset")
					}
				}
			}
			return true
		})
	}
	if bridges != 1 || validations != 1 || other != 0 {
		t.Fatal("single-source structure changed", bridges, validations, other)
	}
	// This is source structure evidence, not a fabricated between-SELECT WAL test.
}
