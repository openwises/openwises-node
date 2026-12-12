package connectivity

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Self-heal unit tests (selfheal.go): every branch on a fake centre.

// legacyAside leaves what 1.0.14-1.0.24 left after device_revoked: a
// rotating record moved to credentials.removed.json and the marker with
// the given code.
func legacyAside(t *testing.T, creds *AgentCredentials, code string) string {
	t.Helper()
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	refresh, _ := readRecord(t, creds).Str("refresh")
	if err := os.Rename(creds.Path, RemovedCredentialsPath(creds.Path)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(NodeRemovedPath(creds.Path), []byte(`{"schema_version":1,"at":1,"code":"`+code+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return refresh
}

func tokensOK(clk *s3Clock) (*http.Response, error) {
	return jsonResp(200, validTokensJSONAt(int64(clk.now())*1000+250000, "wi_at_"+repeat("n", 32), "wi_rt_"+repeat("m", 32))), nil
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestSelfHealRestoresWhenCentreResolves(t *testing.T) {
	creds, clk := s3Creds(t)
	refresh := legacyAside(t, creds, "device_revoked")
	_ = creds.writeBackoffState(RotationResolveStatePath(creds.Path), &selfRecoveryState{JKT: "x", Halted: true, Last: "device_revoked"})
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return tokensOK(clk) }}
	tr := newTestTransport(t, creds, srv)
	if !creds.SelfHealPending() {
		t.Fatal("pending")
	}
	out, err := tr.SelfHealRemoved(context.Background())
	if err != nil || out.State != SelfHealRestored {
		t.Fatalf("self-heal: %+v %v", out, err)
	}
	if len(srv.posts) != 1 || srv.posts[0].refresh != refresh {
		t.Fatalf("posts %+v", srv.posts)
	}
	st, err := os.Stat(creds.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if p, _ := readRecord(t, creds).Str("phase"); p != "ready" {
		t.Fatalf("phase %s", p)
	}
	for _, p := range []string{RemovedCredentialsPath(creds.Path), NodeRemovedPath(creds.Path),
		RotationResolveStatePath(creds.Path), selfHealShadowPath(creds.Path)} {
		if fileExists(p) {
			t.Fatalf("%s left", filepath.Base(p))
		}
	}
	// Nothing more to do.
	if out, _ := tr.SelfHealRemoved(context.Background()); out.State != SelfHealNotApplicable || len(srv.posts) != 1 {
		t.Fatalf("second: %+v", out)
	}
}

func TestSelfHealNotApplicable(t *testing.T) {
	never := func(int, *http.Request) (*http.Response, error) {
		t.Error("asked the centre")
		return jsonResp(500, `{}`), nil
	}
	cases := map[string]func(t *testing.T, creds *AgentCredentials){
		"record_present": func(t *testing.T, creds *AgentCredentials) {
			_ = os.WriteFile(NodeRemovedPath(creds.Path), []byte(`{"code":"device_revoked"}`), 0o600)
		},
		"explicit_node_removed": func(t *testing.T, creds *AgentCredentials) { legacyAside(t, creds, "node_removed") },
		"unknown_code":          func(t *testing.T, creds *AgentCredentials) { legacyAside(t, creds, "owner_removed") },
		"no_marker": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			_ = os.Remove(NodeRemovedPath(creds.Path))
		},
		"no_removed_record": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			_ = os.Remove(RemovedCredentialsPath(creds.Path))
		},
		"removed_record_not_private": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			_ = os.Chmod(RemovedCredentialsPath(creds.Path), 0o644)
		},
		"removed_record_symlink": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			p := RemovedCredentialsPath(creds.Path)
			_ = os.Rename(p, p+".real")
			_ = os.Symlink(p+".real", p)
		},
		"removed_record_garbage": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			_ = os.WriteFile(RemovedCredentialsPath(creds.Path), []byte(`{"x":1}`), 0o600)
		},
		"removed_record_ready": func(t *testing.T, creds *AgentCredentials) {
			legacyAside(t, creds, "device_revoked")
			raw, _ := os.ReadFile(RemovedCredentialsPath(creds.Path))
			_ = os.Remove(RemovedCredentialsPath(creds.Path))
			_ = os.WriteFile(creds.Path, raw, 0o600)
			setRecord(t, creds, func(rec *Record) { rec.Set("phase", "ready") })
			_ = os.Rename(creds.Path, RemovedCredentialsPath(creds.Path))
		},
	}
	for name, prep := range cases {
		t.Run(name, func(t *testing.T) {
			creds, clk := s3Creds(t)
			prep(t, creds)
			srv := &s3Server{t: t, clk: clk, respond: never}
			out, err := newTestTransport(t, creds, srv).SelfHealRemoved(context.Background())
			if err != nil || out.State != SelfHealNotApplicable || len(srv.posts) != 0 {
				t.Fatalf("%+v %v posts %d", out, err, len(srv.posts))
			}
			if name != "record_present" && fileExists(creds.Path) {
				t.Fatal("restored")
			}
			if fileExists(selfHealShadowPath(creds.Path)) {
				t.Fatal("copy left")
			}
		})
	}
}

// Inactive licence or device: nothing restored, the copy removed, the
// next request only after the capped window.
func TestSelfHealInactiveRetriesCapped(t *testing.T) {
	for _, code := range []string{"device_expired", "device_revoked", "license_inactive"} {
		creds, clk := s3Creds(t)
		legacyAside(t, creds, "device_revoked")
		status := 401
		if code == "license_inactive" {
			status = 403
		}
		srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
			return jsonResp(status, `{"error":"`+code+`"}`), nil
		}}
		tr := newTestTransport(t, creds, srv)
		out, err := tr.SelfHealRemoved(context.Background())
		if err != nil || out.State != SelfHealRetry || out.Code != code {
			t.Fatalf("%s: %+v %v", code, out, err)
		}
		if fileExists(creds.Path) || fileExists(selfHealShadowPath(creds.Path)) || !fileExists(RemovedCredentialsPath(creds.Path)) ||
			creds.RemovedMarkerCode() != "device_revoked" {
			t.Fatalf("%s: files changed", code)
		}
		if out, _ := tr.SelfHealRemoved(context.Background()); out.State != SelfHealNotDue || len(srv.posts) != 1 {
			t.Fatalf("%s inside window: %+v", code, out)
		}
		clk.set(s3T0 + InactiveRetryCapSeconds)
		_, _ = tr.SelfHealRemoved(context.Background())
		clk.set(s3T0 + 2*InactiveRetryCapSeconds + 30)
		if out, _ := tr.SelfHealRemoved(context.Background()); out.State != SelfHealRetry || len(srv.posts) != 3 {
			t.Fatalf("%s capped: %+v posts %d", code, out, len(srv.posts))
		}
	}
}

// node_removed: fail closed; the marker becomes explicit and nothing is
// asked again. Other definitive refusals halt for good.
func TestSelfHealRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{{401, "node_removed"}, {400, "invalid_grant"}, {403, "binding_changed"}, {409, "rotation_stale"}} {
		creds, clk := s3Creds(t)
		legacyAside(t, creds, "device_revoked")
		srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
			return jsonResp(tc.status, `{"error":"`+tc.code+`"}`), nil
		}}
		tr := newTestTransport(t, creds, srv)
		out, err := tr.SelfHealRemoved(context.Background())
		if err != nil || out.State != SelfHealRefused || out.Code != tc.code {
			t.Fatalf("%s: %+v %v", tc.code, out, err)
		}
		if fileExists(creds.Path) || fileExists(selfHealShadowPath(creds.Path)) || !fileExists(RemovedCredentialsPath(creds.Path)) {
			t.Fatalf("%s: not closed", tc.code)
		}
		if tc.code == "node_removed" && creds.RemovedMarkerCode() != NodeRemovedCode {
			t.Fatalf("marker %q", creds.RemovedMarkerCode())
		}
		if creds.SelfHealPending() {
			t.Fatalf("%s: still pending", tc.code)
		}
		clk.set(s3T0 + 86400)
		_, _ = tr.SelfHealRemoved(context.Background())
		if len(srv.posts) != 1 {
			t.Fatalf("%s: asked again", tc.code)
		}
	}
}

// A crash after the rename: the next run finishes the clean-up.
func TestSelfHealFinishesAfterCrash(t *testing.T) {
	creds, clk := s3Creds(t)
	legacyAside(t, creds, "device_revoked")
	raw, _ := os.ReadFile(RemovedCredentialsPath(creds.Path))
	if err := os.WriteFile(creds.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return tokensOK(clk) }}
	tr := newTestTransport(t, creds, srv)
	// Without a recorded restore the files stay (an operator's doing).
	_, _ = tr.SelfHealRemoved(context.Background())
	if !fileExists(NodeRemovedPath(creds.Path)) {
		t.Fatal("cleaned without a recorded restore")
	}
	_ = creds.writeBackoffState(SelfHealStatePath(creds.Path), &selfRecoveryState{JKT: "k", Last: SelfHealRestored})
	_, _ = tr.SelfHealRemoved(context.Background())
	if fileExists(NodeRemovedPath(creds.Path)) || fileExists(RemovedCredentialsPath(creds.Path)) || !fileExists(creds.Path) || len(srv.posts) != 0 {
		t.Fatal("clean-up")
	}
}
