package connectivity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Token refusal states (noderemoved.go; 1.0.14, revised in 1.0.25 after
// the a production node incident of 2026-12-03).

// Legacy refresh (production default, no rotation_id) refused with the
// centre's explicit node_removed (401 or 403): terminal. The record is
// moved aside, the marker left with code node_removed, nothing more is
// sent, and only init (a new install code) starts over.
func TestLegacyRefreshNodeRemovedRemovesNode(t *testing.T) {
	for _, status := range []int{401, 403} {
		creds, clk := s3Creds(t)
		keyBefore, _ := readRecord(t, creds).Str("private_key")
		srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
			return jsonResp(status, `{"error":"node_removed"}`), nil
		}}
		tr := newTestTransport(t, creds, srv)
		if err := s3Start(t, creds, tr); !errors.Is(err, ErrNodeRemoved) {
			t.Fatalf("%d send: %v", status, err)
		}
		if _, err := os.Lstat(creds.Path); !os.IsNotExist(err) || !creds.NodeRemoved() || creds.RemovedMarkerCode() != NodeRemovedCode {
			t.Fatalf("%d not removed: %v %q", status, err, creds.RemovedMarkerCode())
		}
		if st, err := os.Stat(NodeRemovedPath(creds.Path)); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("marker mode %v %v", st, err)
		}
		kept, err := NewAgentCredentials(RemovedCredentialsPath(creds.Path), testOrigin, testSiteID, testBinding(), clk.now)
		if err != nil {
			t.Fatal(err)
		}
		if k, _ := readRecord(t, kept).Str("private_key"); k != keyBefore {
			t.Fatal("kept record is not the removed one")
		}
		clk.set(s3T0 + 4000)
		if out, err := tr.ResolveRotation(context.Background()); err != nil || out.State != ResolveNotEligible {
			t.Fatalf("resolve after removal: %+v %v", out, err)
		}
		if out, err := tr.SelfHealRemoved(context.Background()); err != nil || out.State != SelfHealNotApplicable {
			t.Fatalf("self-heal after a real removal: %+v %v", out, err)
		}
		if len(srv.posts) != 1 || srv.hb != 0 {
			t.Fatalf("posts %d hb %d", len(srv.posts), srv.hb)
		}
		if phase, err := creds.Initialize(); err != nil || phase != "new" || creds.NodeRemoved() {
			t.Fatalf("init: %s %v", phase, err)
		}
		if k, _ := readRecord(t, creds).Str("private_key"); k == keyBefore {
			t.Fatal("init reused the removed key")
		}
	}
}

// Legacy refresh refused with device_revoked / device_expired (401 or
// 403): since 1.0.25 never a removal. The record stays rotating with its
// chain point and key; the resolve retries with the capped backoff.
func TestLegacyRefreshDeviceRevokedKeepsRecord(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{{401, "device_revoked"}, {403, "device_revoked"}, {401, "device_expired"}} {
		creds, clk := s3Creds(t)
		before := readRecord(t, creds)
		keyBefore, _ := before.Str("private_key")
		refreshBefore, _ := before.Str("refresh")
		srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
			return jsonResp(tc.status, `{"error":"`+tc.code+`"}`), nil
		}}
		tr := newTestTransport(t, creds, srv)
		if err := s3Start(t, creds, tr); err == nil || errors.Is(err, ErrNodeRemoved) {
			t.Fatalf("%+v send: %v", tc, err)
		}
		rec := readRecord(t, creds)
		if p, _ := rec.Str("phase"); p != "rotating" || creds.NodeRemoved() {
			t.Fatalf("%+v phase %s marker %v", tc, p, creds.NodeRemoved())
		}
		if k, _ := rec.Str("private_key"); k != keyBefore {
			t.Fatal("key changed")
		}
		if r, _ := rec.Str("refresh"); r != refreshBefore {
			t.Fatal("chain point changed")
		}
		out, err := tr.ResolveRotation(context.Background())
		if err != nil || out.State != ResolveRetry || out.Code != tc.code || out.NextAt != s3T0+30 {
			t.Fatalf("%+v resolve: %+v %v", tc, out, err)
		}
		if _, err := os.Lstat(creds.Path); err != nil || creds.NodeRemoved() {
			t.Fatalf("%+v resolve set the record aside", tc)
		}
	}
}

// license_inactive (and the device codes): the resolve backoff follows
// 30, 120 and then stays at InactiveRetryCapSeconds (was a fixed hour);
// same chain point, no new key; adopted once active again.
func TestLegacyRefreshLicenseInactiveRetriesCapped(t *testing.T) {
	creds, clk := s3Creds(t)
	before := readRecord(t, creds)
	keyBefore, _ := before.Str("private_key")
	refreshBefore, _ := before.Str("refresh")
	active := false
	srv := &s3Server{t: t, clk: clk, respond: func(n int, r *http.Request) (*http.Response, error) {
		if active {
			return jsonResp(200, validTokensJSONAt(int64(clk.now())*1000+250000, "wi_at_"+repeat("n", 32), "wi_rt_"+repeat("m", 32))), nil
		}
		return jsonResp(403, `{"error":"license_inactive"}`), nil
	}}
	tr := newTestTransport(t, creds, srv)
	if err := s3Start(t, creds, tr); err == nil || errors.Is(err, ErrNodeRemoved) {
		t.Fatalf("send: %v", err)
	}
	now := int64(s3T0)
	for i, want := range []int64{30, 120, 120, 120, 120, 120} {
		clk.set(now)
		out, err := tr.ResolveRotation(context.Background())
		if err != nil || out.State != ResolveRetry || out.Code != LicenseInactiveCode || out.NextAt != now+want {
			t.Fatalf("resolve %d: %+v %v (want +%d)", i, out, err, want)
		}
		clk.set(now + want - 1)
		if out, _ := tr.ResolveRotation(context.Background()); out.State != ResolveNotDue {
			t.Fatalf("resolve %d inside the window: %+v", i, out)
		}
		now += want
	}
	view, err := creds.RotationResolveStatus()
	if err != nil || view.Halted || view.Last != LicenseInactiveCode {
		t.Fatalf("view %+v %v", view, err)
	}
	for i, p := range srv.posts[1:] {
		if p.refresh != refreshBefore || p.rotationID != "" {
			t.Fatalf("resolve %d chain point changed: %+v", i, p)
		}
	}
	if k, _ := readRecord(t, creds).Str("private_key"); k != keyBefore {
		t.Fatal("a new key was minted")
	}
	active = true
	clk.set(now)
	if out, err := tr.ResolveRotation(context.Background()); err != nil || out.State != ResolveResolved {
		t.Fatalf("resolve after reactivation: %+v %v", out, err)
	}
	if p, _ := readRecord(t, creds).Str("phase"); p != "ready" {
		t.Fatalf("phase %s", p)
	}
}

// Other causes keep the ordinary backoff (600 s after the second retry).
func TestResolveBackoffUncappedForProtocolCauses(t *testing.T) {
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(500, `{"error":"server_error"}`), nil
	}}
	tr := newTestTransport(t, creds, srv)
	now := int64(s3T0)
	for i, want := range []int64{30, 120, 600, 1800} {
		clk.set(now)
		out, _ := tr.ResolveRotation(context.Background())
		if out.State != ResolveRetry || out.NextAt != now+want {
			t.Fatalf("resolve %d: %+v want +%d", i, out, want)
		}
		now += want
	}
}

// A rotation resolve refused with node_removed (the device key was
// proved): terminal. binding_changed stays a halt with the record kept.
func TestResolveNodeRemovedRemovesNode(t *testing.T) {
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(401, `{"error":"node_removed"}`), nil
	}}
	tr := newTestTransport(t, creds, srv)
	out, err := tr.ResolveRotation(context.Background())
	if err != nil || out.State != ResolveHalted || out.Code != NodeRemovedCode || !errors.Is(out.Err, ErrNodeRemoved) {
		t.Fatalf("resolve: %+v %v", out, err)
	}
	if _, err := os.Lstat(creds.Path); !os.IsNotExist(err) || creds.RemovedMarkerCode() != NodeRemovedCode {
		t.Fatal("not removed")
	}
	creds2, clk2 := s3Creds(t)
	setRecord(t, creds2, func(rec *Record) { rec.Set("phase", "rotating") })
	srv2 := &s3Server{t: t, clk: clk2, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(403, `{"error":"binding_changed"}`), nil
	}}
	out, err = newTestTransport(t, creds2, srv2).ResolveRotation(context.Background())
	if err != nil || out.State != ResolveHalted || out.Code != "binding_changed" || creds2.NodeRemoved() {
		t.Fatalf("binding_changed: %+v %v", out, err)
	}
	if _, err := os.Lstat(creds2.Path); err != nil {
		t.Fatal("binding_changed removed the record")
	}
}

// device_revoked / device_expired on the resolve: retried, never halted,
// never a removal (the incident's answer).
func TestResolveDeviceRevokedRetries(t *testing.T) {
	for _, status := range []int{401, 403} {
		creds, clk := s3Creds(t)
		setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
		srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
			return jsonResp(status, `{"error":"device_revoked"}`), nil
		}}
		tr := newTestTransport(t, creds, srv)
		for i := 0; i < 4; i++ {
			out, err := tr.ResolveRotation(context.Background())
			if err != nil || out.State != ResolveRetry || out.Code != DeviceRevokedCode || out.NextAt-int64(clk.now()) > InactiveRetryCapSeconds {
				t.Fatalf("%d resolve %d: %+v %v", status, i, out, err)
			}
			clk.set(out.NextAt)
		}
		if _, err := os.Lstat(creds.Path); err != nil || creds.NodeRemoved() {
			t.Fatal("record set aside")
		}
		if view, _ := creds.RotationResolveStatus(); view.Halted {
			t.Fatal("halted")
		}
	}
}

// A history halted on device_revoked by 1.0.14-1.0.24 (same key and
// chain point) no longer blocks: the next resolve is sent at once.
func TestResolveLegacyHaltedDeviceRevokedHistoryUnhalted(t *testing.T) {
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	rec := readRecord(t, creds)
	_, p, err := creds.resolveEligible(rec)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := recordJKT(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := creds.writeBackoffState(RotationResolveStatePath(creds.Path), &selfRecoveryState{
		JKT: historyKey(jkt, p), Attempts: 5, NextAt: s3T0 + 3600, Halted: true, Last: "device_revoked"}); err != nil {
		t.Fatal(err)
	}
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(200, validTokensJSONAt(int64(clk.now())*1000+250000, "wi_at_"+repeat("n", 32), "wi_rt_"+repeat("m", 32))), nil
	}}
	out, err := newTestTransport(t, creds, srv).ResolveRotation(context.Background())
	if err != nil || out.State != ResolveResolved || len(srv.posts) != 1 {
		t.Fatalf("resolve: %+v %v posts %d", out, err, len(srv.posts))
	}
	// binding_changed halts stay halts.
	creds2, clk2 := s3Creds(t)
	setRecord(t, creds2, func(rec *Record) { rec.Set("phase", "rotating") })
	rec2 := readRecord(t, creds2)
	_, p2, _ := creds2.resolveEligible(rec2)
	jkt2, _ := recordJKT(rec2)
	_ = creds2.writeBackoffState(RotationResolveStatePath(creds2.Path), &selfRecoveryState{
		JKT: historyKey(jkt2, p2), Attempts: 1, Halted: true, Last: "binding_changed"})
	srv2 := &s3Server{t: t, clk: clk2, respond: func(int, *http.Request) (*http.Response, error) { return jsonResp(500, `{}`), nil }}
	if out, _ := newTestTransport(t, creds2, srv2).ResolveRotation(context.Background()); out.State != ResolveHalted || len(srv2.posts) != 0 {
		t.Fatalf("binding_changed halt: %+v", out)
	}
}

// A persisted backoff keyed to other credentials (an operator restore
// or replacement since the last attempt; also an older agent's history
// format) is reset: the resolve is sent at once.
func TestResolveHistoryResetsWhenCredentialsChanged(t *testing.T) {
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(500, `{"error":"server_error"}`), nil
	}}
	tr := newTestTransport(t, creds, srv)
	for i := 0; i < 3; i++ {
		out, _ := tr.ResolveRotation(context.Background())
		clk.set(out.NextAt)
	}
	clk.set(int64(clk.now()) - 1)
	if out, _ := tr.ResolveRotation(context.Background()); out.State != ResolveNotDue {
		t.Fatalf("inside the window: %+v", out)
	}
	posts := len(srv.posts)
	// The credentials change (same key and refresh, new access token).
	setRecord(t, creds, func(rec *Record) { rec.Set("access", "wi_at_"+repeat("z", 32)) })
	out, _ := tr.ResolveRotation(context.Background())
	if out.State != ResolveRetry || len(srv.posts) != posts+1 || out.NextAt != int64(clk.now())+30 {
		t.Fatalf("after change: %+v posts %d", out, len(srv.posts)-posts)
	}
	// An older agent's history format for the same chain point.
	rec := readRecord(t, creds)
	_, p, _ := creds.resolveEligible(rec)
	jkt, _ := recordJKT(rec)
	sum := oldHistoryKey(jkt, p)
	_ = creds.writeBackoffState(RotationResolveStatePath(creds.Path), &selfRecoveryState{JKT: sum, Attempts: 4, NextAt: int64(clk.now()) + 3600, Last: "sent"})
	if out, _ := tr.ResolveRotation(context.Background()); out.State != ResolveRetry {
		t.Fatalf("old history format not reset: %+v", out)
	}
}

// A successful heartbeat drops the persisted resolve backoff.
func TestResetRotationResolve(t *testing.T) {
	creds, _ := s3Creds(t)
	path := RotationResolveStatePath(creds.Path)
	if err := creds.ResetRotationResolve(); err != nil {
		t.Fatalf("absent: %v", err)
	}
	if err := creds.writeBackoffState(path, &selfRecoveryState{JKT: "k", Attempts: 3, NextAt: s3T0 + 600, Last: "sent"}); err != nil {
		t.Fatal(err)
	}
	if err := creds.ResetRotationResolve(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("state kept")
	}
	if _, err := os.Lstat(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
}

func TestTakeUpdateCheck(t *testing.T) {
	mk := func(raw string) *Record {
		v, err := ParseOrderedJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return v.(*Record)
	}
	cases := []struct {
		raw  string
		sent bool
		at   int64
		ok   bool
	}{
		{`{"a":1}`, true, 0, true},
		{`{"a":1,"update_check":{"at":1790000000}}`, true, 1790000000, true},
		{`{"a":1,"update_check":{"at":1790000000}}`, false, 0, true},
		{`{"a":1,"update_check":{"at":0}}`, true, 0, false},
		{`{"a":1,"update_check":{"at":1,"x":2}}`, true, 0, false},
		{`{"a":1,"update_check":null}`, true, 0, false},
	}
	for _, c := range cases {
		doc := mk(c.raw)
		at, ok := takeUpdateCheck(doc, c.sent)
		if at != c.at || ok != c.ok || doc.Has("update_check") || !doc.Has("a") {
			t.Fatalf("%s sent=%v: at %d ok %v keys %v", c.raw, c.sent, at, ok, doc.Keys())
		}
	}
	if !ValidCaps([]string{"update_check"}) || ValidCaps(nil) || ValidCaps([]string{"a", "a"}) || ValidCaps([]string{"Bad"}) {
		t.Fatal("ValidCaps")
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

// oldHistoryKey is the history key of agents up to 1.0.24.
func oldHistoryKey(jkt string, p resolvePoint) string {
	sum := sha256.Sum256([]byte(p.rotationID + "\x00" + p.refresh))
	return jkt + "." + hex.EncodeToString(sum[:8])
}
