//go:build linux

package ide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const submitTestPassword = "SyntheticSafePassword23"

func submitTestWire() map[string]any {
	return map[string]any{"protocol": provisionJobProtocol, "user_id": int64(1), "attempted": true, "outcome_unknown": false, "cleanup_pending": false, "port": 19001, "existing": false, "prepared": true, "stored": true, "extension_schedule_pending": true, "temporary_password": submitTestPassword}
}
func submitJSON(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestProvisionSubmitStrictReply(t *testing.T) {
	for _, kind := range []string{"fresh", "existing", "storedFailure", "earlyFailure", "wrongUser", "missingField", "null", "unknown", "duplicate", "trailing", "oversize", "passwordOnError", "missingPassword", "existingPassword", "falseStored", "unknownSuccess", "cleanupSuccess", "badExit"} {
		t.Run(kind, func(t *testing.T) {
			m := submitTestWire()
			code := 0
			want := false
			switch kind {
			case "fresh":
				want = true
			case "existing":
				m["existing"] = true
				m["prepared"] = false
				delete(m, "temporary_password")
				want = true
			case "storedFailure":
				code = 1
				m["error"] = "provision_job_incomplete"
				delete(m, "temporary_password")
				want = true
			case "earlyFailure":
				code = 1
				m["error"] = "provision_job_incomplete"
				m["user_id"] = 0
				m["attempted"] = false
				m["prepared"] = false
				m["stored"] = false
				m["port"] = 0
				delete(m, "temporary_password")
				want = true
			case "wrongUser":
				m["user_id"] = 2
			case "missingField":
				delete(m, "prepared")
			case "null":
				m["prepared"] = nil
			case "unknown":
				m["surprise"] = true
			case "passwordOnError":
				code = 1
				m["error"] = "provision_job_incomplete"
			case "missingPassword":
				delete(m, "temporary_password")
			case "existingPassword":
				m["existing"] = true
				m["prepared"] = false
			case "falseStored":
				m["stored"] = false
			case "unknownSuccess":
				m["outcome_unknown"] = true
			case "cleanupSuccess":
				m["cleanup_pending"] = true
			case "badExit":
				code = 78
			}
			raw := submitJSON(t, m)
			switch kind {
			case "duplicate":
				raw = append([]byte(`{"protocol":"ignored",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(` {}`)...)
			case "oversize":
				raw = append(raw, []byte(strings.Repeat(" ", 8193))...)
			}
			r, e := decodeProvisionSubmit(raw, code, 1)
			if (e == nil) != want {
				t.Fatal("strict reply result", e)
			}
			if want && code == 0 && kind == "fresh" && r.Provisioned().TemporaryPassword() != submitTestPassword {
				t.Fatal("explicit sensitive accessor lost")
			}
			if strings.Contains(fmt.Sprintf("%v %#v", r, r), submitTestPassword) {
				t.Fatal("formatter exposed secret")
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), submitTestPassword) {
				t.Fatal("default JSON exposed secret")
			}
		})
	}
}
func submitFixture(t *testing.T) (*ProvisionJobCaller, *provisionJobEnv, *int) {
	t.Helper()
	e := provisionJobFixture(t, false)
	dir, err := os.MkdirTemp("/tmp", "TestProvisionSubmitProgram-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path, digest := provisionJobTestProgram(t, dir, "ide-provision-job")
	service := &Service{Enabled: true, Repo: SQLRepository{DB: e.db}, Now: func() time.Time { return time.Unix(100, 0) }}
	p, err := NewProvisionJobCaller(service, e.db, &ProvisionJobCallerOptions{Enabled: true, JobPath: path, JobSHA256: digest, ConfigPath: e.config})
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic private ownership fixture, not proof of actual sudo execution.
	p.uid = func() int { return e.home.UID }
	calls := new(int)
	p.run = func(ctx context.Context, job string, args []string) ([]byte, int, bool, bool, bool) {
		*calls++
		want := []string{"--server-config", e.config, "--user-id", "1", "--actor", "user:1"}
		if job != path || strings.Join(args, "|") != strings.Join(want, "|") {
			t.Fatal("fixed invocation changed")
		}
		return submitJSON(t, submitTestWire()), 0, true, false, false
	}
	return p, e, calls
}
func TestProvisionSubmitBindingAndFixedInvocation(t *testing.T) {
	p, e, calls := submitFixture(t)
	out, err := p.Provision(context.Background(), 1, "user:1")
	if err != nil || !out.Attempted() || out.Provisioned().TemporaryPassword() != submitTestPassword || *calls != 1 {
		t.Fatal("bound recording call failed", out, err)
	}
	base := p.run
	for _, kind := range []string{"disabled", "rootCaller", "badActor", "wrongUser", "noKey", "foreignDB", "publicManifest", "wrongDigest", "lateKey", "malformed", "storedFailure", "existing"} {
		t.Run(kind, func(t *testing.T) {
			p.run = base
			p.enabled = true
			p.uid = func() int { return e.home.UID }
			p.digest = strings.TrimPrefix(filepath.Base(p.job), "ide-provision-job-")
			if _, err := e.db.Exec(`UPDATE main.gateway_keys SET key_id='synthetic-live-id'`); err != nil {
				t.Fatal(err)
			}
			id := int64(1)
			actor := "user:1"
			before := *calls
			switch kind {
			case "disabled":
				p.enabled = false
			case "rootCaller":
				p.uid = func() int { return 0 }
			case "badActor":
				actor = "bad\nactor"
			case "wrongUser":
				id = 2
			case "noKey":
				if _, err := e.db.Exec(`UPDATE main.gateway_keys SET key_id=''`); err != nil {
					t.Fatal(err)
				}
			case "foreignDB":
				p.db = nil
			case "publicManifest":
				if err := os.Chmod(e.config, 0644); err != nil {
					t.Fatal(err)
				}
			case "wrongDigest":
				p.digest = strings.Repeat("0", 64)
			case "lateKey":
				p.run = func(c context.Context, j string, a []string) ([]byte, int, bool, bool, bool) {
					b, n, s, u, k := base(c, j, a)
					if _, err := e.db.Exec(`UPDATE main.gateway_keys SET key_id='synthetic-other-id'`); err != nil {
						t.Fatal(err)
					}
					return b, n, s, u, k
				}
			case "malformed":
				p.run = func(context.Context, string, []string) ([]byte, int, bool, bool, bool) {
					*calls++
					return []byte(`{}`), 0, true, false, false
				}
			case "storedFailure":
				p.run = func(context.Context, string, []string) ([]byte, int, bool, bool, bool) {
					*calls++
					m := submitTestWire()
					delete(m, "temporary_password")
					m["error"] = "provision_job_incomplete"
					return submitJSON(t, m), 1, true, false, false
				}
			case "existing":
				p.run = func(context.Context, string, []string) ([]byte, int, bool, bool, bool) {
					*calls++
					m := submitTestWire()
					delete(m, "temporary_password")
					m["prepared"] = false
					m["existing"] = true
					m["attempted"] = false
					return submitJSON(t, m), 0, true, false, false
				}
			}
			out, err := p.Provision(context.Background(), id, actor)
			p.db = e.db
			if chmodErr := os.Chmod(e.config, 0600); chmodErr != nil {
				t.Fatal(chmodErr)
			}
			if kind == "existing" {
				if err != nil || !out.Provisioned().Existing() || out.Provisioned().TemporaryPassword() != "" {
					t.Fatal("existing replay", out, err)
				}
				return
			}
			if err == nil || out.Provisioned().TemporaryPassword() != "" {
				t.Fatal("negative call leaked success", out, err)
			}
			if kind == "lateKey" || kind == "malformed" {
				if !out.OutcomeUnknown() || *calls != before+1 {
					t.Fatal("lost outcome/replayed", out)
				}
			} else if kind == "storedFailure" {
				if !errors.Is(err, ErrProvisionStartPending) || !out.Provisioned().Stored() || *calls != before+1 {
					t.Fatal("stored state discarded", out, err)
				}
			} else if *calls != before {
				t.Fatal("refused input reached process")
			}
		})
	}
}
func TestProvisionSubmitOwnedCancellationAndDefaultOff(t *testing.T) {
	off, err := NewProvisionJobCaller(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, e := off.Provision(context.Background(), 1, "user:1"); !errors.Is(e, ErrDisabled) || v.Attempted() {
		t.Fatal("default OFF started", v, e)
	}
	p, _, calls := submitFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	p.run = func(c context.Context, _ string, _ []string) ([]byte, int, bool, bool, bool) {
		*calls++
		close(entered)
		<-c.Done()
		return nil, -1, true, true, true
	}
	done := make(chan ProvisionJobResult, 1)
	go func() {
		v, e := p.Provision(ctx, 1, "user:1")
		if e == nil {
			t.Error("cancel became success")
		}
		done <- v
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("recorded process not entered")
	}
	cancel()
	select {
	case v := <-done:
		if !v.Attempted() || !v.OutcomeUnknown() || !v.CleanupPending() || v.Provisioned().TemporaryPassword() != "" || *calls != 1 {
			t.Fatal("unknown cleanup/result lost", v)
		}
	case <-time.After(time.Second):
		t.Fatal("caller did not return")
	}
}

func TestProvisionSubmitUnknownStoredState(t *testing.T) {
	p, _, calls := submitFixture(t)
	p.run = func(context.Context, string, []string) ([]byte, int, bool, bool, bool) {
		*calls++
		m := submitTestWire()
		delete(m, "temporary_password")
		m["error"] = "provision_job_incomplete"
		m["outcome_unknown"] = true
		return submitJSON(t, m), 1, true, false, false
	}
	out, err := p.Provision(context.Background(), 1, "user:1")
	if !errors.Is(err, ErrProvisionUnknown) || !out.OutcomeUnknown() || !out.Provisioned().Stored() || out.Provisioned().TemporaryPassword() != "" || *calls != 1 {
		t.Fatal("unknown saved state must not become definite startup failure", out, err)
	}
}
