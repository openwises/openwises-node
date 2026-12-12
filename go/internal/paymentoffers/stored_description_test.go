package paymentoffers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

func descriptionFakeData() portal.OperatorOfferData {
	d := portal.OperatorOfferData{TableType: "table", TableName: "central_payment_offers", Found: true, Values: map[string]any{"id": "caller-offer", "product_ref": "caller-product", "name": "Caller DATA 🌍", "amount": int64(1900), "currency": "usd", "kind": "subscription", "interval": "year", "days": int64(365), "max_instances": int64(1), "enabled": int64(1), "interval_count": int64(1)}}
	keys := make([]string, 0, len(layout))
	for k := range layout {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := portal.OperatorOfferColumn{Name: k, Type: layout[k], NotNull: 1}
		if k == "id" {
			c.NotNull = 0
			c.PrimaryKey = 1
		}
		d.Columns = append(d.Columns, c)
	}
	return d
}
func descriptionClone(d portal.OperatorOfferData) portal.OperatorOfferData {
	d.Columns = append([]portal.OperatorOfferColumn(nil), d.Columns...)
	if d.Values != nil {
		vals := map[string]any{}
		for k, v := range d.Values {
			vals[k] = v
		}
		d.Values = vals
	}
	return d
}
func TestStoredOfferDescriptionActualSQL(t *testing.T) {
	raw, e := os.ReadFile("testdata/stored-description-source.json")
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != "15e01c007c84c08f30ed39ce517dc908386f8b737e4f432dd0a2c14821501288" {
		t.Fatal("new source refs changed")
	}
	var p struct {
		Original string `json:"original_source_sha256"`
		Cases    []struct {
			ID       string `json:"source_case"`
			Raw      string `json:"canonical_raw"`
			Revision string `json:"revision"`
		} `json:"source_cases"`
	}
	if e = json.Unmarshal(raw, &p); e != nil {
		t.Fatal(e)
	}
	if p.Original != "b9e85c44d186cb3e925efaa88d65c6a3b8c3ff6d30dfb8b4f287a3ecbcf51124" || len(p.Cases) != 3 {
		t.Fatal("wrong source references")
	}
	all := fixture(t)
	for _, c := range p.Cases {
		t.Run(c.ID, func(t *testing.T) {
			sc := caseByID(t, all, c.ID)
			a := owner(t, all, sc)
			id := txt(object(sc["input"])["id"])
			before := tableState(t, a)
			data, e := a.ReadOperatorOffer(id)
			if e != nil {
				t.Fatal(e)
			}
			input := descriptionClone(data)
			got, e := DescribeStoredData(data, id)
			if e != nil {
				t.Fatal(e)
			}
			if string(got.RawCanonicalBytes()) != c.Raw || got.Revision() != c.Revision {
				t.Fatal("actual SQL/source canonical bytes/hash mismatch")
			}
			if !reflect.DeepEqual(data, input) || tableState(t, a) != before {
				t.Fatal("pure call mutated data/SQL")
			}
			reader, e := New(a, &Options{Enabled: true})
			if e != nil {
				t.Fatal(e)
			}
			old, e := reader.Read(id)
			if e != nil || old.Fields() != got.Fields() || string(old.RawCanonicalBytes()) != c.Raw || old.Revision() != got.Revision() {
				t.Fatal("old helpers drifted", e)
			}
			if c.ID == "disabled_stored_row" && got.Fields().Enabled != 0 {
				t.Fatal("disabled data became enabled")
			}
		})
	}
}
func TestStoredOfferDescriptionShapeBoundary(t *testing.T) {
	tests := []struct {
		name     string
		mut      func(*portal.OperatorOfferData)
		expected string
		err      error
	}{
		{"missing_table", func(d *portal.OperatorOfferData) { d.TableType = ""; d.Found = false }, "caller-offer", ErrUnavailable},
		{"supported_missing_row", func(d *portal.OperatorOfferData) { d.Found = false; d.Values = nil }, "caller-offer", ErrNotFound},
		{"wrong_expectedID", func(*portal.OperatorOfferData) {}, "other", ErrUnavailable},
		{"extra_arbitrary_value", func(d *portal.OperatorOfferData) { d.Values["unexpected"] = make(chan int) }, "caller-offer", ErrUnavailable},
		{"missing_plus_unknown_key_same_size", func(d *portal.OperatorOfferData) { delete(d.Values, "name"); d.Values["other"] = make(chan int) }, "caller-offer", ErrUnavailable},
		{"known_key_wrong_type_no_canonical_panic", func(d *portal.OperatorOfferData) { d.Values["name"] = map[string]any{"x": func() {}} }, "caller-offer", ErrUnavailable},
		{"bool_enabled", func(d *portal.OperatorOfferData) { d.Values["enabled"] = true }, "caller-offer", ErrUnavailable},
		{"JSON_number_is_not_SQL_integer", func(d *portal.OperatorOfferData) { d.Values["amount"] = json.Number("1900") }, "caller-offer", ErrUnavailable},
		{"float_integer_is_not_SQL_integer", func(d *portal.OperatorOfferData) { d.Values["amount"] = float64(1900) }, "caller-offer", ErrUnavailable},
		{"extra_generated_column", func(d *portal.OperatorOfferData) {
			d.Columns = append(d.Columns, portal.OperatorOfferColumn{Name: "extra", Type: "TEXT", Hidden: 2})
		}, "caller-offer", ErrUnavailable},
		{"duplicate_column", func(d *portal.OperatorOfferData) { d.Columns[1] = d.Columns[0] }, "caller-offer", ErrUnavailable},
		{"invalid_UTF8", func(d *portal.OperatorOfferData) { d.Values["name"] = string([]byte{0xff}) }, "caller-offer", ErrUnavailable},
		{"month12_not_year1", func(d *portal.OperatorOfferData) {
			d.Values["interval"] = "month"
			d.Values["interval_count"] = int64(12)
		}, "caller-offer", ErrUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := descriptionFakeData()
			tc.mut(&d)
			before := descriptionClone(d)
			defer func() {
				if p := recover(); p != nil {
					t.Fatal("arbitrary DATA panicked")
				}
			}()
			got, e := DescribeStoredData(d, tc.expected)
			if !errors.Is(e, tc.err) || !reflect.DeepEqual(got, StoredOfferDescription{}) {
				t.Fatal("wrong classification/retained result", e)
			}
			if !reflect.DeepEqual(d, before) {
				t.Fatal("rejected input mutated")
			}
		})
	}
}
func TestStoredOfferDescriptionCopiesFormattingAndNoSource(t *testing.T) {
	d := descriptionFakeData()
	got, e := DescribeStoredData(d, "caller-offer")
	if e != nil {
		t.Fatal(e)
	}
	originalRaw := string(got.RawCanonicalBytes())
	originalFields := got.Fields()
	originalRevision := got.Revision()
	d.Values["name"] = "MUTATED INPUT"
	d.Columns[0].Name = "MUTATED COLUMN"
	f := got.Fields()
	f.Name = "MUTATED RETURN"
	b := got.RawCanonicalBytes()
	b[0] = '!'
	if string(got.RawCanonicalBytes()) != originalRaw || got.Fields() != originalFields || got.Revision() != originalRevision {
		t.Fatal("mutable reference retained")
	}
	for _, v := range []any{got, &got} {
		j, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		for _, s := range []string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), string(j)} {
			if strings.Contains(s, "caller-") || strings.Contains(s, originalRevision) || strings.Contains(s, "🌍") {
				t.Fatal("implicit value/pointer format leaked caller data")
			}
		}
	}
	typ := reflect.TypeOf(got)
	if typ.ConvertibleTo(reflect.TypeOf(Snapshot{})) {
		t.Fatal("DATA convertible to old sourced Snapshot")
	}
	for _, name := range []string{"SourceState", "QualifiesC", "AuthorizesCheckout", "Paid", "Owner"} {
		if _, ok := typ.MethodByName(name); ok {
			t.Fatal("pure DATA exposes source/authority method", name)
		}
	}
	// This accepted input never came from a DB: success is explicitly NOT source.
}
func TestStoredOfferDescriptionPureStructure(t *testing.T) {
	f, e := parser.ParseFile(token.NewFileSet(), "stored_description.go", nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	helpers := map[string]int{}
	bad := 0
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "DescribeStoredData" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch v := c.Fun.(type) {
			case *ast.Ident:
				helpers[v.Name]++
			case *ast.SelectorExpr:
				if v.Sel.Name == "Read" || v.Sel.Name == "Open" || v.Sel.Name == "ReadOperatorOffer" || v.Sel.Name == "Exec" || v.Sel.Name == "Query" {
					bad++
				}
			}
			return true
		})
	}
	for _, name := range []string{"supported", "fields", "canonical"} {
		if helpers[name] != 1 {
			t.Fatal("helper not directly reused", name, helpers[name])
		}
	}
	if bad != 0 {
		t.Fatal("unexpected IO call")
	}
}
