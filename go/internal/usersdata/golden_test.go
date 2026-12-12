package usersdata

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/legacybrand"
)

func readFixture(t *testing.T, name string, v any) {
	t.Helper()
	b, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "gateway", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func normalize(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func typedArg(v any) any {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil
	}
	s := m["v"].(string)
	switch m["t"] {
	case "int":
		var n int64
		if _, err := fmt.Sscan(s, &n); err != nil || fmt.Sprint(n) != s {
			return s // beyond int64: Python str() of the int is the same text
		}
		return n
	case "float":
		f, ok := gateway.PyFloat(s)
		if !ok {
			panic(s)
		}
		return f
	}
	return s
}

func amountShape(a *gateway.Amount) any {
	if a == nil {
		return nil
	}
	t := map[gateway.AmountKind]string{gateway.AmountInt: "int", gateway.AmountFloat: "float", gateway.AmountStr: "str"}[a.Kind]
	return map[string]any{"t": t, "v": a.String()}
}

func limitsShape(ls []gateway.Limit) any {
	out := []any{}
	for _, l := range ls {
		out = append(out, map[string]any{"period": l.Period, "tokens": amountShape(l.Tokens), "cost": amountShape(l.Cost)})
	}
	return out
}

// pairsShape mirrors the generator's jsonable() of a list of dicts.
func pairsShape(ls []gateway.Limit) any {
	out := []any{}
	for _, l := range ls {
		am := func(a *gateway.Amount) any {
			if a == nil {
				return nil
			}
			s := amountShape(a).(map[string]any)
			return []any{[]any{"t", s["t"]}, []any{"v", s["v"]}}
		}
		out = append(out, []any{[]any{"period", l.Period}, []any{"tokens", am(l.Tokens)}, []any{"cost", am(l.Cost)}})
	}
	return out
}

func pyFloatVal(f float64) any { return f }

func TestGoldenNumAndEffectiveLimits(t *testing.T) {
	var g struct {
		Cases []struct {
			Fn     string          `json:"fn"`
			Args   map[string]any  `json:"args"`
			Result json.RawMessage `json:"result"`
			Repr   string          `json:"result_repr"`
			Error  *struct{ Type, Msg string }
		} `json:"cases"`
	}
	readFixture(t, "golden.json", &g)
	n := 0
	for i, tc := range g.Cases {
		var got any
		var err error
		switch tc.Fn {
		case "num":
			kind := KindInt
			if tc.Args["kind"] == "float" {
				kind = KindFloat
			}
			got, err = Num(typedArg(tc.Args["v"]), kind)
			if f, ok := got.(float64); ok && err == nil && gateway.PyFloatRepr(f) != tc.Repr {
				t.Errorf("case %d num %v: float repr go %s python %s", i, tc.Args, gateway.PyFloatRepr(f), tc.Repr)
			}
		case "effective_limits":
			row := func(v any) Row {
				m, ok := v.(map[string]any)
				if !ok {
					return nil
				}
				r := Row{}
				for k, x := range m {
					r[k] = typedArg(x)
				}
				return r
			}
			got = pairsShape(EffectiveLimits(row(tc.Args["user"]), row(tc.Args["plan"])))
		default:
			continue
		}
		n++
		if tc.Error != nil {
			var ue *UserError
			if !errors.As(err, &ue) || tc.Error.Type != "UserError" || err.Error() != tc.Error.Msg {
				t.Errorf("case %d %s %v: error go %v python %v", i, tc.Fn, tc.Args, err, *tc.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d %s %v: unexpected %v", i, tc.Fn, tc.Args, err)
			continue
		}
		var want any
		_ = json.Unmarshal(tc.Result, &want)
		if g := normalize(got); !reflect.DeepEqual(g, want) {
			t.Errorf("case %d %s %v:\n go     %v\n python %v", i, tc.Fn, tc.Args, g, want)
		}
	}
	t.Logf("replayed %d num/effective_limits cases", n)
}

// fakeNative records native writes like the generator and fails by index.
type fakeNative struct {
	calls []any
	fail  map[int]bool
	hook  func(kind string)
}

func (f *fakeNative) record(kind, key string, value any) error {
	idx := len(f.calls)
	f.calls = append(f.calls, map[string]any{"kind": kind, "key": key, "value": value})
	if f.hook != nil {
		f.hook(kind)
	}
	if f.fail[idx] {
		return &gateway.Error{Msg: "PRIVATE_NATIVE_CONTEXT"}
	}
	return nil
}

func (f *fakeNative) SetLimits(key string, ls []gateway.Limit) error {
	return f.record("limits", key, limitsShape(ls))
}

func (f *fakeNative) SetModels(key string, p []string) error {
	return f.record("models", key, append([]string{}, p...))
}

type writers struct {
	Schema    map[string]string   `json:"schema"`
	Seed      []string            `json:"seed"`
	Variants  map[string][]string `json:"variants"`
	Scenarios []struct {
		Op      string          `json:"op"`
		Variant string          `json:"variant"`
		Fails   []int           `json:"fails"`
		Input   map[string]any  `json:"input"`
		User    *int64          `json:"user"`
		Plan    *int64          `json:"plan"`
		Result  json.RawMessage `json:"result"`
		Error   *struct{ Type, Msg string }
		Native  []any            `json:"native"`
		After   map[string][]Row `json:"after"`
		Plans   []map[string]any `json:"plans"`
	} `json:"scenarios"`
}

func openDB(t *testing.T, w *writers) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "platform.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, tbl := range []string{"plans", "users", "gateway_keys", "audit_log"} {
		if _, err := db.Exec(w.Schema[tbl]); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func resetDB(t *testing.T, db *sql.DB, stmts []string) {
	t.Helper()
	for _, q := range []string{"DELETE FROM gateway_keys", "DELETE FROM users", "DELETE FROM plans", "DELETE FROM audit_log"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
}

func snapshot(t *testing.T, db *sql.DB) map[string]any {
	t.Helper()
	s := &Store{DB: db}
	var out map[string]any
	if err := s.DefaultSession(context.Background(), func(c *Conn) error {
		users, err := c.Query("SELECT * FROM users ORDER BY id")
		if err != nil {
			return err
		}
		audit, err := c.Query("SELECT actor,action,target,detail,created_at FROM audit_log ORDER BY id")
		out = map[string]any{"users": rowsOrEmpty(users), "audit": rowsOrEmpty(audit)}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func rowsOrEmpty(r []Row) []Row {
	if r == nil {
		return []Row{}
	}
	return r
}

func errTypeOf(err error) string {
	switch {
	case IsUserError(err):
		return "UserError"
	case gateway.IsGatewayError(err):
		return "GatewayError"
	}
	return fmt.Sprintf("%T", err)
}

func newStore(db *sql.DB, native Gateway) *Store {
	tok := 0
	return &Store{DB: db, Gateway: native, Now: func() int64 { return 1000 },
		Token: func() string { tok++; return fmt.Sprintf("%032x", tok) }}
}

func TestGoldenWriters(t *testing.T) {
	var w writers
	readFixture(t, "writers.json", &w)
	db := openDB(t, &w)
	ctx := context.Background()
	counts := map[string]int{}
	for i, sc := range w.Scenarios {
		resetDB(t, db, append(append([]string(nil), w.Seed...), w.Variants[sc.Variant]...))
		native := &fakeNative{fail: map[int]bool{}, calls: []any{}}
		for _, f := range sc.Fails {
			native.fail[f] = true
		}
		s := newStore(db, native)
		uid := int64(1)
		if sc.User != nil {
			uid = *sc.User
		}
		var res any
		var err error
		switch sc.Op {
		case "set_user_limits":
			err = s.SetUserLimits(ctx, uid, decodeForm(sc.Input), "admin")
		case "edit_user":
			var r EditResult
			r, err = s.EditUser(ctx, uid, decodeForm(sc.Input), "admin")
			res = map[string]any{"gateway_synced": r.GatewaySynced}
		case "apply_plan":
			err = s.ApplyPlan(ctx, uid)
		case "change_plan":
			var r EditResult
			r, err = s.ChangePlan(ctx, uid, 2, "admin")
			res = map[string]any{"gateway_synced": r.GatewaySynced}
		case "save_plan":
			pid := int64(0)
			if sc.Plan != nil {
				pid = *sc.Plan
			}
			var id int64
			var errs []string
			id, errs, err = s.SavePlan(ctx, decodeForm(sc.Input), "admin", pid)
			res = []any{id, errs}
		case "delete_plan":
			err = s.DeletePlan(ctx, *sc.Plan, "admin")
		default:
			t.Fatalf("unknown op %s", sc.Op)
		}
		counts[sc.Op]++
		name := fmt.Sprintf("scenario %d %s/%s fails=%v input=%v", i, sc.Op, sc.Variant, sc.Fails, sc.Input)
		if sc.Error != nil {
			if err == nil || errTypeOf(err) != sc.Error.Type || err.Error() != sc.Error.Msg {
				t.Errorf("%s: error go %v (%s) python %v", name, err, errTypeOf(err), *sc.Error)
			}
		} else if err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		} else if sc.Op == "edit_user" || sc.Op == "change_plan" || sc.Op == "save_plan" {
			var want any
			_ = json.Unmarshal(sc.Result, &want)
			if got := normalize(res); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: result go %v python %v", name, got, want)
			}
		}
		if got, want := normalize(native.calls), normalize(sc.Native); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: native calls\n go     %v\n python %v", name, got, want)
		}
		if got, want := normalize(snapshot(t, db)), normalize(sc.After); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: DB state\n go     %v\n python %v", name, got, want)
		}
		if sc.Plans != nil {
			var plans []Row
			_ = s.DefaultSession(ctx, func(c *Conn) error {
				var err error
				plans, err = c.Query("SELECT * FROM plans ORDER BY id")
				return err
			})
			if got, want := normalize(rowsOrEmpty(plans)), normalize(sc.Plans); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: plans\n go     %v\n python %v", name, got, want)
			}
		}
	}
	t.Logf("replayed %d writer scenarios: %v", len(w.Scenarios), counts)
}

// decodeForm keeps JSON numbers as Python ints/floats and strings as str.
func decodeForm(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if f, ok := v.(float64); ok {
			if f == float64(int64(f)) {
				out[k] = int64(f)
			} else {
				out[k] = f
			}
			continue
		}
		out[k] = v
	}
	return out
}
