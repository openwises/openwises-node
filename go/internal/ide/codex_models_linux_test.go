//go:build linux

package ide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/gateway"
)

type modelAuthorityExecutor struct {
	t      *testing.T
	calls  int
	output string
	err    error
	action func()
}

func (e *modelAuthorityExecutor) Exec(argv []string, input *string, timeout time.Duration) (gateway.Result, error) {
	e.t.Helper()
	e.calls++
	if !reflect.DeepEqual(argv, []string{"synthetic-never-executed-gateway", "gateway-key", "limit", "synthetic-live-id", "list"}) || input != nil || timeout != time.Second {
		e.t.Fatalf("unexpected fixed concrete client operation")
	}
	if e.action != nil {
		e.action()
	}
	return gateway.Result{Stdout: e.output}, e.err
}

type modelAuthorityEnv struct {
	*provisionJobEnv
	a    *CodexModelAuthority
	exec *modelAuthorityExecutor
}

func newModelAuthorityEnv(t *testing.T) *modelAuthorityEnv {
	t.Helper()
	env := provisionJobFixture(t, false)
	if _, e := env.db.Exec(`PRAGMA foreign_keys=ON;ALTER TABLE plans ADD COLUMN models TEXT;INSERT INTO plans(id,ssh_access,models)VALUES(1,1,'gpt-*');UPDATE users SET plan_id=1,ugroup='codex';CREATE TABLE kv_store(key TEXT PRIMARY KEY,value BLOB)`); e != nil {
		t.Fatal(e)
	}
	ex := &modelAuthorityExecutor{t: t, output: "fixture: no limit"}
	c := gateway.NewClient([]string{"synthetic-never-executed-gateway"}, time.Second)
	c.Exec = ex
	a, e := NewCodexModelAuthority(env.db, c, &CodexModelAuthorityOptions{Enabled: true, DataDirectory: env.dir, ConfigDirectory: env.configDir, OwnerUID: env.home.UID, GatewayPublicURL: "https://gateway.example.com", Now: func() time.Time { return time.Unix(100, 0) }})
	if e != nil {
		t.Fatal(e)
	}
	out := &modelAuthorityEnv{env, a, ex}
	out.prefs(t, map[string]any{})
	return out
}
func (e *modelAuthorityEnv) prefs(t *testing.T, changes map[string]any) {
	t.Helper()
	m := map[string]any{"schema": 1, "enabled": true, "model": "gpt-test", "responses_verified": true, "gateway_url": "https://gateway.example.com/v1"}
	for k, v := range changes {
		m[k] = v
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := readProvisionJobCrypto(e.configDir, e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := crypto.encrypt(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.db.Exec(`INSERT OR REPLACE INTO main.kv_store VALUES('ide_codex_profile',?)`, blob); err != nil {
		t.Fatal(err)
	}
}
func modelAuthorityDenied(t *testing.T, e *modelAuthorityEnv, wantCalls int) {
	t.Helper()
	scope, err := e.a.Models(context.Background(), 1)
	if !errors.Is(err, ErrCodexModelUnavailable) || !reflect.DeepEqual(scope, CodexModelScope{}) || e.exec.calls != wantCalls {
		t.Fatalf("expected zero refusal/calls%d, got scope=%#v err=%v calls=%d", wantCalls, scope, err, e.exec.calls)
	}
}
func TestCodexModelAuthorityActualCryptoStrictUsage(t *testing.T) {
	for _, shape := range []struct{ name, usage string }{
		{"explicit-no-limit", "fixture: no limit"},
		{"complete-window", "Key synthetic-live-id\nWindow per day\nTokens 1 used of 100, 99 left\nCost $0.01 used of $1.00, $0.99 left\nState open"},
	} {
		t.Run(shape.name, func(t *testing.T) {
			e := newModelAuthorityEnv(t)
			e.exec.output = shape.usage
			scope, err := e.a.Models(context.Background(), 1)
			if err != nil || scope.Model != "gpt-test" || !scope.ProviderSupportsResponses || !reflect.DeepEqual(scope.PermittedModels, []string{"gpt-test"}) || e.exec.calls != 1 {
				t.Fatalf("real parsed authority: %#v %v", scope, err)
			}
			scope.PermittedModels[0] = "mutated"
			next, err := e.a.Models(context.Background(), 1)
			if err != nil || next.PermittedModels[0] != "gpt-test" {
				t.Fatal("returned slice aliases authority")
			}
		})
	}
}
func TestCodexModelAuthorityFailsBeforeGateway(t *testing.T) {
	cases := []struct {
		name   string
		change func(*testing.T, *modelAuthorityEnv)
	}{
		{"responses-unverified", func(t *testing.T, e *modelAuthorityEnv) { e.prefs(t, map[string]any{"responses_verified": false}) }},
		{"disabled-profile", func(t *testing.T, e *modelAuthorityEnv) { e.prefs(t, map[string]any{"enabled": false}) }},
		{"wrong-gateway", func(t *testing.T, e *modelAuthorityEnv) {
			e.prefs(t, map[string]any{"gateway_url": "https://other.example.com/v1"})
		}},
		{"bad-schema", func(t *testing.T, e *modelAuthorityEnv) { e.prefs(t, map[string]any{"schema": 2}) }},
		{"model-not-in-plan", func(t *testing.T, e *modelAuthorityEnv) { e.prefs(t, map[string]any{"model": "other"}) }},
		{"expired", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.users SET expires_at=100`); err != nil {
				t.Fatal(err)
			}
		}},
		{"suspended", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.users SET status='suspended'`); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong-group", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.users SET ugroup='claude'`); err != nil {
				t.Fatal(err)
			}
		}},
		{"no-ssh", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.users SET ssh_access=0;UPDATE main.plans SET ssh_access=0`); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing-profile", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`DELETE FROM main.kv_store`); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad-cipher", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.kv_store SET value=x'010203'`); err != nil {
				t.Fatal(err)
			}
		}},
		{"unsafe-key", func(t *testing.T, e *modelAuthorityEnv) {
			if _, err := e.db.Exec(`UPDATE main.gateway_keys SET key_id='-option'`); err != nil {
				t.Fatal(err)
			}
		}},
		{"master-symlink", func(t *testing.T, e *modelAuthorityEnv) {
			p := filepath.Join(e.configDir, "master.key")
			if err := os.Rename(p, p+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".old", p); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { e := newModelAuthorityEnv(t); c.change(t, e); modelAuthorityDenied(t, e, 0) })
	}
}
func TestCodexModelAuthorityUsageAndCurrentBinding(t *testing.T) {
	for _, c := range []struct {
		name, output string
		err          error
		mutation     string
	}{
		{name: "missing-usage"},
		{name: "gateway-error", err: errors.New("private underlying details")},
		{name: "exhausted-tokens", output: "Key synthetic-live-id\nWindow per day\nTokens 100 used of 100, 0 left\nCost $0.01 used of $1.00, $0.99 left\nState open"},
		{name: "exhausted-cost", output: "Key synthetic-live-id\nWindow per day\nTokens 1 used of 100, 99 left\nCost $1.00 used of $1.00, $0.00 left\nState open"},
		{name: "unknown-nonfinite", output: "Key synthetic-live-id\nWindow per day\nTokens 1 used, no cap\nCost $NaN used, no cap\nState open"},
		{name: "current-key-changed", output: "fixture: no limit", mutation: `UPDATE main.gateway_keys SET key_id='new-key'`},
		{name: "plan-changed", output: "fixture: no limit", mutation: `UPDATE main.plans SET models='other-*'`},
		{name: "current-profile-changed", output: "fixture: no limit", mutation: `DELETE FROM main.kv_store`},
		{name: "expiry-after-read", output: "fixture: no limit", mutation: `UPDATE main.users SET expires_at=100`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newModelAuthorityEnv(t)
			e.exec.output = c.output
			e.exec.err = c.err
			if c.mutation != "" {
				e.exec.action = func() {
					if _, err := e.db.Exec(c.mutation); err != nil {
						t.Fatal(err)
					}
				}
			}
			modelAuthorityDenied(t, e, 1)
		})
	}
}
func TestCodexModelAuthorityOFFPhysicalMainAndRedaction(t *testing.T) {
	t.Run("off-no-I-O", func(t *testing.T) {
		a, err := NewCodexModelAuthority(nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, err := a.Models(context.Background(), 1)
		if !errors.Is(err, ErrDisabled) || !reflect.DeepEqual(v, CodexModelScope{}) {
			t.Fatal("OFF must precede all I/O")
		}
	})
	t.Run("main-not-temp", func(t *testing.T) {
		e := newModelAuthorityEnv(t)
		if _, err := e.db.Exec(`CREATE TEMP TABLE kv_store(key TEXT,value BLOB);DELETE FROM main.kv_store`); err != nil {
			t.Fatal(err)
		}
		modelAuthorityDenied(t, e, 0)
	})
	t.Run("wrong-main", func(t *testing.T) {
		e := newModelAuthorityEnv(t)
		e.a.opts.DataDirectory = e.configDir
		modelAuthorityDenied(t, e, 0)
	})
	t.Run("static-values", func(t *testing.T) {
		e := newModelAuthorityEnv(t)
		for _, v := range []any{e.a, *e.a} {
			for _, f := range []string{"%v", "%+v", "%#v"} {
				s := fmt.Sprintf(f, v)
				if strings.Contains(s, e.dir) || strings.Contains(s, "synthetic-live-id") || strings.Contains(s, "gpt-test") {
					t.Fatal("private authority formatted")
				}
			}
			b, err := json.Marshal(v)
			if err != nil || string(b) != `{"type":"OpenWisesCodexModelAuthority"}` {
				t.Fatal("private authority JSON")
			}
		}
	})
}

func TestCodexModelAuthorityAcceptedPreferenceDomain(t *testing.T) {
	for _, schema := range []any{true, 1.0, json.Number("1.0000000000000001")} {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			e := newModelAuthorityEnv(t)
			e.prefs(t, map[string]any{"schema": schema})
			v, err := e.a.Models(context.Background(), 1)
			if err != nil || v.Model != "gpt-test" || !v.ProviderSupportsResponses {
				t.Fatalf("accepted source schema compatibility: %v", err)
			}
		})
	}
}
