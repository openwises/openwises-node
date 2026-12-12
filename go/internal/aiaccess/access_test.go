package aiaccess

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

const (
	key      = "sk-synthetic-current-1"
	otherKey = "sk-synthetic-current-2"
	now      = int64(2_000_000_000)
)

type valuesFixture struct {
	Fnmatch [][]any `json:"fnmatch"`
	Models  [][]any `json:"models"`
	Split   [][]any `json:"split"`
}

func fixture(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "modproxy", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func TestFnmatchCaseMatchesPython(t *testing.T) {
	var f valuesFixture
	fixture(t, "values.json", &f)
	bad := 0
	for _, c := range f.Fnmatch {
		name, pat := c[0].(string), c[1].(string)
		got, err := FnmatchCase(name, pat)
		switch want := c[2].(type) {
		case bool:
			if err != nil || got != want {
				bad++
				if bad < 10 {
					t.Errorf("fnmatchcase(%q, %q): go %v %v python %v", name, pat, got, err, want)
				}
			}
		case string:
			if err == nil {
				bad++
				if bad < 10 {
					t.Errorf("fnmatchcase(%q, %q): go %v python %s", name, pat, got, want)
				}
			}
		}
	}
	if bad != 0 || len(f.Fnmatch) < 6000 {
		t.Fatalf("%d of %d fnmatch cases differ", bad, len(f.Fnmatch))
	}
}

func cpString(v any) string {
	var rs []rune
	for _, x := range v.([]any) {
		rs = append(rs, rune(x.(float64)))
	}
	// Lone surrogates have no UTF-8 form: use the WTF-8 bytes the JSON
	// loader produces for them.
	var b []byte
	for _, r := range rs {
		if r >= 0xD800 && r <= 0xDFFF {
			b = append(b, byte(0xE0|(r>>12)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
			continue
		}
		b = append(b, string(r)...)
	}
	return string(b)
}

func TestValidateModelAndSplitMatchPython(t *testing.T) {
	var f valuesFixture
	fixture(t, "values.json", &f)
	for _, c := range f.Models {
		m := cpString(c[0])
		if got := ValidateModel(m) == nil; got != c[1].(bool) {
			t.Errorf("validate_model(%q): go %v", m, got)
		}
	}
	for _, c := range f.Split {
		got := PlanModels(c[0].(string))
		want := []string{}
		for _, x := range c[1].([]any) {
			want = append(want, x.(string))
		}
		if fmt.Sprint(got) != fmt.Sprint(want) || len(got) != len(want) {
			t.Errorf("split(%q): go %q python %q", c[0], got, want)
		}
	}
}

type env struct {
	db       *sql.DB
	aead     cipher.AEAD
	uid, oth int64
	plan     int64
}

func (e *env) enc(s string) []byte {
	n := make([]byte, 12)
	_, _ = rand.Read(n)
	return e.aead.Seal(n, n, []byte(s), []byte("gateway-key"))
}

func (e *env) dec(b []byte) (string, error) {
	if len(b) < 12 {
		return "", errors.New("short")
	}
	p, err := e.aead.Open(nil, b[:12], b[12:], []byte("gateway-key"))
	return string(p), err
}

func (e *env) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// setup mirrors the test_ai_access.py `authority` fixture.
func setup(t *testing.T) *env {
	var hf struct {
		Schema []string `json:"schema"`
	}
	fixture(t, "http.json", &hf)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range hf.Schema {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	e := &env{db: db, aead: g}
	e.exec(t, "INSERT INTO plans(id,name,duration_days,concurrency,models,created_at) VALUES (1,'synthetic-plan',30,3,'allowed-model',0)")
	for n, s := range []string{key, otherKey} {
		e.exec(t, "INSERT INTO users(id,username,status,plan_id,expires_at,ugroup,concurrency,created_at) VALUES (?,?,'active',1,?,'all',2,0)",
			n+1, fmt.Sprintf("synthetic-user-%d", n+1), now+3600)
		e.exec(t, "INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES (?,?,?,?,0)",
			n+1, fmt.Sprintf("synthetic-user-%d", n+1), fmt.Sprintf("synthetic-key-id-%d", n+1), e.enc(s))
	}
	e.uid, e.oth, e.plan = 1, 2, 1
	return e
}

func strp(s string) *string { return &s }

func TestAccountDecisionIsSafeMetadata(t *testing.T) {
	e := setup(t)
	d, err := AccountAccess(context.Background(), e.db, e.uid, strp("codex"), now)
	if err != nil || !d.Allowed || d.Reason != "allowed" || d.Concurrency == nil || *d.Concurrency != 2 || !d.KeyPresent {
		t.Fatalf("%+v %v", d, err)
	}
	if s := fmt.Sprintf("%+v", d); contains(s, key) || contains(s, otherKey) {
		t.Fatal("decision carries a secret")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestDisplayGroupIsMetadataNotEntitlement(t *testing.T) {
	e := setup(t)
	for _, c := range []struct {
		group string
		tool  *string
		ok    bool
	}{{"all", nil, true}, {"all", strp("codex"), true}, {"all", strp("claude"), true}, {"openai", strp("codex"), true},
		{"claude", strp("claude"), true}, {"claude", strp("codex"), true}, {"openai", strp("claude"), true},
		{"gemini", nil, true}, {"gemini", strp("codex"), true}, {"unknown", nil, true}, {"", nil, true},
		{"all", strp("unknown"), false}} {
		e.exec(t, "UPDATE users SET ugroup=? WHERE id=1", c.group)
		d, err := AccountAccess(context.Background(), e.db, e.uid, c.tool, now)
		want := "allowed"
		if !c.ok {
			want = "tool_not_supported"
		}
		if err != nil || d.Allowed != c.ok || d.Reason != want {
			t.Errorf("%+v: %+v %v", c, d, err)
		}
	}
}

func TestRevokedAccountReasons(t *testing.T) {
	for _, c := range []struct{ q, reason string }{
		{"UPDATE users SET status='suspended' WHERE id=1", "inactive"},
		{"UPDATE users SET status='expired' WHERE id=1", "inactive"},
		{"UPDATE users SET status='invited' WHERE id=1", "inactive"},
		{"UPDATE users SET expires_at=0 WHERE id=1", "expired"},
		{"UPDATE users SET expires_at=NULL WHERE id=1", "expired"},
		{"UPDATE users SET plan_id=NULL WHERE id=1", "plan_missing"},
		{"UPDATE gateway_keys SET key_id=NULL WHERE user_id=1", "key_missing"},
		{"UPDATE gateway_keys SET key_id='  ' WHERE user_id=1", "key_missing"},
		{"DELETE FROM gateway_keys WHERE user_id=1", "key_missing"},
	} {
		e := setup(t)
		e.exec(t, c.q)
		d, err := AccountAccess(context.Background(), e.db, e.uid, nil, now)
		if err != nil || d.Reason != c.reason || d.Allowed {
			t.Errorf("%s: %+v %v", c.q, d, err)
		}
		_, err = AssertCurrentKey(context.Background(), e.db, e.uid, key, nil, false, e.dec, now)
		var de *DeniedError
		if !errors.As(err, &de) || de.Reason != c.reason {
			t.Errorf("%s: assert %v", c.q, err)
		}
	}
}

func TestExpiryExactBoundaryIsDenied(t *testing.T) {
	e := setup(t)
	e.exec(t, "UPDATE users SET expires_at=12345 WHERE id=1")
	d, _ := AccountAccess(context.Background(), e.db, e.uid, nil, 12345)
	if d.Reason != "expired" {
		t.Fatal(d.Reason)
	}
	d, _ = AccountAccess(context.Background(), e.db, e.uid, nil, 12344)
	if d.Reason != "allowed" {
		t.Fatal(d.Reason)
	}
}

func TestAccountMissing(t *testing.T) {
	e := setup(t)
	for _, id := range []int64{999999, 0, -1} {
		d, err := AccountAccess(context.Background(), e.db, id, nil, now)
		if err != nil || d.Reason != "account_missing" || d.Allowed {
			t.Errorf("%d: %+v %v", id, d, err)
		}
	}
	if _, err := AssertCurrentKey(context.Background(), e.db, e.uid, "", nil, false, e.dec, now); !errors.Is(err, ErrAccessDenied) {
		t.Fatal(err)
	}
}

func TestCurrentKeyRotationAndCrossUser(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, false, e.dec, now); err != nil {
		t.Fatal(err)
	}
	if _, err := AssertCurrentKey(ctx, e.db, e.oth, key, nil, false, e.dec, now); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("another user's key accepted: %v", err)
	}
	e.exec(t, "UPDATE gateway_keys SET secret_enc=? WHERE user_id=1", e.enc("sk-synthetic-rotated"))
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, false, e.dec, now); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("rotated key accepted: %v", err)
	}
}

func TestDBOrCryptoFailureIsUnavailable(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	bad := func([]byte) (string, error) { return "", errors.New("PRIVATE_CRYPTO_SENTINEL") }
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, false, bad, now); !errors.Is(err, ErrUnavailable) ||
		contains(err.Error(), "PRIVATE") {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE gateway_keys SET secret_enc='text-not-blob' WHERE user_id=1")
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, false, e.dec, now); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	e.db.Close()
	if _, err := AccountAccess(ctx, e.db, e.uid, nil, now); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestInvalidMetadataIsUnavailable(t *testing.T) {
	for _, q := range []string{"UPDATE users SET expires_at='never' WHERE id=1", "UPDATE users SET concurrency=-1 WHERE id=1",
		"UPDATE users SET concurrency=1.5 WHERE id=1", "UPDATE users SET concurrency='x' WHERE id=1"} {
		e := setup(t)
		e.exec(t, q)
		if _, err := AccountAccess(context.Background(), e.db, e.uid, nil, now); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestPlanCapAndDefaultSemantics(t *testing.T) {
	e := setup(t)
	e.exec(t, "UPDATE users SET concurrency=NULL WHERE id=1")
	d, _ := AccountAccess(context.Background(), e.db, e.uid, nil, now)
	if d.Concurrency == nil || *d.Concurrency != 3 {
		t.Fatal(d.Concurrency)
	}
	e.exec(t, "UPDATE plans SET concurrency=NULL WHERE id=1")
	d, _ = AccountAccess(context.Background(), e.db, e.uid, nil, now)
	if d.Concurrency != nil {
		t.Fatal(*d.Concurrency)
	}
	e.exec(t, "UPDATE users SET concurrency=0 WHERE id=1")
	e.exec(t, "UPDATE plans SET concurrency=4 WHERE id=1")
	d, _ = AccountAccess(context.Background(), e.db, e.uid, nil, now)
	if d.Concurrency == nil || *d.Concurrency != 4 {
		t.Fatal("zero user cap must fall through to the plan cap")
	}
}

func TestCurrentKeyBindsModelToSamePlanSnapshot(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.exec(t, "UPDATE plans SET models='custom/*' WHERE id=1")
	if d, err := AssertCurrentKey(ctx, e.db, e.uid, key, strp("custom/alias"), false, e.dec, now); err != nil || !d.Allowed {
		t.Fatal(err)
	}
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, strp("other-model"), false, e.dec, now); !errors.Is(err, ErrModelDenied) {
		t.Fatal(err)
	}
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, strp(""), false, e.dec, now); !errors.Is(err, ErrInvalidModel) {
		t.Fatal(err)
	}
}

func TestUnresolvedRouteRequiresSameFreshPlanSnapshot(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.exec(t, "UPDATE plans SET models='' WHERE id=1")
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, true, e.dec, now); err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE plans SET models='synthetic-*' WHERE id=1")
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, true, e.dec, now); !errors.Is(err, ErrModelDenied) {
		t.Fatal(err)
	}
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, false, e.dec, now); err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE plans SET models=CAST('invalid-model-metadata' AS BLOB) WHERE id=1")
	if _, err := AssertCurrentKey(ctx, e.db, e.uid, key, nil, true, e.dec, now); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	for scope, want := range map[string]bool{"": true, "*": true, "**": true, "specific/* *": true, "?": false,
		"model-*": false, "*specific*": false, "[a-z]*": false} {
		if got, err := Unrestricted(scope); err != nil || got != want {
			t.Errorf("unrestricted(%q) = %v %v", scope, got, err)
		}
	}
}

func TestModelAllowedForUI(t *testing.T) {
	if ok, err := ModelAllowed("allowed-model", "allowed-model"); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, _ := ModelAllowed("allowed-model", "not-allowed"); ok {
		t.Fatal("allowed")
	}
	if ok, err := ModelAllowed("", "opaque-alias"); !ok || err != nil {
		t.Fatal(err)
	}
	if _, err := ModelAllowed(nil, "opaque-alias"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	for _, c := range []struct {
		models, model string
		ok            bool
	}{{"gpt-*", "gpt-custom", true}, {"claude-*", "gpt-custom", false}, {"custom/team-*", "custom/team-alias", true},
		{"", "my completely custom alias", true}, {"GPT-*", "gpt-custom", false}, {"vendor/model-?", "vendor/model-a", true}} {
		if ok, err := ModelAllowed(c.models, c.model); err != nil || ok != c.ok {
			t.Errorf("%+v: %v %v", c, ok, err)
		}
	}
}
