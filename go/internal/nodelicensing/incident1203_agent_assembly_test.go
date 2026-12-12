//go:build crossline

package licensing_test

// a production node incident (2026-12-03 19:00:50Z), end to end: the real Go agent
// (AgentTransport + RotationScheduler with rotation resolve and self-heal)
// over the real hubroutes /instance/v1 handler and the real
// InstanceService (synthetic SQLite, synthetic keys, fake clock; no real
// account, no network).
//
// The licence lapses, the device expires with it, the centre answers
// device_revoked once (the old centre's answer for an expired device,
// injected on the wire), then the licence and device are renewed. The
// node must recover with no operator step. A real removal under My nodes
// must still set the credentials aside and need a new install code.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

// revokedOnce answers the next token request with 401 device_revoked
// (an old centre's answer for an expired device) without forwarding it.
type revokedOnce struct {
	inner http.RoundTripper
	armed bool
	hits  int
}

func (r *revokedOnce) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.armed && req.URL.Path == licensing.TokenPath {
		r.armed = false
		r.hits++
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			req.Body.Close()
		}
		return &http.Response{StatusCode: 401, Status: "401 Unauthorized", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:  http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
			Body:    io.NopCloser(bytes.NewReader([]byte(`{"error":"device_revoked"}`))),
			Request: req}, nil
	}
	return r.inner.RoundTrip(req)
}

// startIncident (re)starts the agent with the wire wrapped by revokedOnce
// and the self-heal hook installed, as cmd/agent run does.
func startIncident(t *testing.T, n *crashNode) *revokedOnce {
	t.Helper()
	n.start(t)
	ro := &revokedOnce{inner: n.wire}
	n.tr.SetRoundTripper(ro)
	n.sched = agent.NewRotationScheduler(n.tr, nil, nil)
	n.sched.SetRotationResolve(n.tr.ResolveRotation)
	n.sched.SetSelfHeal(n.tr.SelfHealRemoved)
	return ro
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func assertNotSetAside(t *testing.T, n *crashNode) {
	t.Helper()
	p := filepath.Join(n.dir, "credentials.json")
	if !exists(p) || exists(connectivity.RemovedCredentialsPath(p)) || exists(connectivity.NodeRemovedPath(p)) {
		t.Fatalf("credentials set aside: creds %v removed %v marker %v", exists(p),
			exists(connectivity.RemovedCredentialsPath(p)), exists(connectivity.NodeRemovedPath(p)))
	}
}

// lapse expires the licence and the device (its expiry follows it).
func lapse(t *testing.T, n *crashNode) int64 {
	n.env.SetLicenseActive(false)
	return n.env.SetDeviceExpiry(t, n.env.Now()-1)
}

func TestIncident1203LicenceLapseRecoversWithoutOperator(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	ro := startIncident(t, n)
	if err := n.heartbeat(t); err != nil {
		t.Fatalf("first heartbeat: %v", err)
	}
	n.dueForRotation(t)
	devExpiry := lapse(t, n)
	// The rotation at the heartbeat is refused (licence inactive):
	// the record stays rotating with its chain point.
	if err := n.heartbeat(t); err == nil {
		t.Fatal("heartbeat with a lapsed licence succeeded")
	}
	if p := n.phase(t); p != "rotating" {
		t.Fatalf("phase %q", p)
	}
	assertNotSetAside(t, n)
	// The scheduler's resolve: the real centre says device_expired.
	out, err := n.sched.Step(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	view, _ := n.creds.RotationResolveStatus()
	if out.State == connectivity.RotationReady || view.Halted || view.Last != connectivity.DeviceExpiredCode ||
		view.NextAt > n.env.Now()+connectivity.InactiveRetryCapSeconds {
		t.Fatalf("resolve on lapse: %+v view %+v", out, view)
	}
	st, err := agent.ComputeLocalStatus(n.creds, n.dir)
	if err != nil || *st.LockReason != connectivity.DeviceInactiveReason || *st.NextAction != "retry_soon" {
		t.Fatalf("status %+v %v", st, err)
	}
	// The old centre's answer: device_revoked, once. Never a removal.
	for i := 0; i < 4; i++ {
		n.env.Set(view.NextAt)
		ro.armed = i == 0
		if _, err := n.sched.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
		view, _ = n.creds.RotationResolveStatus()
		if view.Halted || view.NextAt-n.env.Now() > connectivity.InactiveRetryCapSeconds {
			t.Fatalf("step %d: backoff not capped: %+v", i, view)
		}
		assertNotSetAside(t, n)
	}
	if ro.hits != 1 {
		t.Fatalf("device_revoked injected %d times", ro.hits)
	}
	// A restart while still lapsed: nothing set aside, still retrying.
	ro = startIncident(t, n)
	assertNotSetAside(t, n)
	// The centre renews licence and device (centre-81).
	n.env.SetLicenseActive(true)
	n.env.SetDeviceExpiry(t, devExpiry)
	n.env.Set(view.NextAt)
	out, err = n.sched.Step(context.Background())
	if err != nil || out.State != connectivity.RotationReady || out.Code != "rotation_resolved" {
		t.Fatalf("after renewal: %+v %v (resolve %v, wire %v)", out, err, n.sched.ResolveOutcomes(), n.wire.entries())
	}
	if err := n.heartbeat(t); err != nil {
		t.Fatalf("heartbeat after renewal: %v", err)
	}
	if n.wire.count(licensing.EnrollPath) != 0 || n.revoked(t) != 0 {
		t.Fatalf("operator path used: enroll %d revoked %d", n.wire.count(licensing.EnrollPath), n.revoked(t))
	}
	assertNotSetAside(t, n)
}

// A node left by agents 1.0.14-1.0.24 after the incident: credentials
// set aside with marker code device_revoked and a halted resolve
// history. After the renewal the self-heal restores it by itself.
func TestIncident1203LegacySetAsideSelfHeals(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	startIncident(t, n)
	if err := n.heartbeat(t); err != nil {
		t.Fatal(err)
	}
	n.dueForRotation(t)
	devExpiry := lapse(t, n)
	_ = n.heartbeat(t)
	if p := n.phase(t); p != "rotating" {
		t.Fatalf("phase %q", p)
	}
	legacySetAside(t, n)
	// Restart while still lapsed: the self-heal asks, gets device_expired
	// and keeps waiting; nothing restored, nothing lost.
	startIncident(t, n)
	credsPath := filepath.Join(n.dir, "credentials.json")
	// (Without a record the rotation step itself reports the missing
	// file, as before; only the self-heal outcome matters here.)
	if out, _ := n.sched.Step(context.Background()); out.State == connectivity.RotationReady {
		t.Fatalf("step while lapsed: %+v", out)
	}
	if exists(credsPath) || !exists(connectivity.RemovedCredentialsPath(credsPath)) {
		t.Fatal("restored before the centre confirmed")
	}
	if st, _ := agent.ComputeLocalStatus(n.creds, n.dir); *st.NextAction != "self_heal" {
		t.Fatalf("status next_action %q", *st.NextAction)
	}
	// Inside the window: no request.
	tokenPosts := n.wire.count(licensing.TokenPath)
	if _, _ = n.sched.Step(context.Background()); n.wire.count(licensing.TokenPath) != tokenPosts {
		t.Fatal("asked again inside the window")
	}
	// Renewal, then the next window: restored, ready, heartbeating.
	n.env.SetLicenseActive(true)
	n.env.SetDeviceExpiry(t, devExpiry)
	n.env.Set(n.env.Now() + connectivity.InactiveRetryCapSeconds)
	out, err := n.sched.Step(context.Background())
	if err != nil || out.State != connectivity.RotationReady || out.Code != "self_healed" {
		t.Fatalf("self-heal: %+v %v (wire %v)", out, err, n.wire.entries())
	}
	st, err := os.Stat(credsPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("restored credentials mode %v %v", st, err)
	}
	assertNotSetAside(t, n)
	if exists(filepath.Join(n.dir, "rotation-resolve.json")) || exists(filepath.Join(n.dir, "credentials.selfheal.json")) {
		t.Fatal("stale resolve state or copy left")
	}
	if p := n.phase(t); p != "ready" {
		t.Fatalf("phase %q", p)
	}
	if err := n.heartbeat(t); err != nil {
		t.Fatalf("heartbeat after self-heal: %v", err)
	}
	if n.wire.count(licensing.EnrollPath) != 0 || n.revoked(t) != 0 {
		t.Fatal("operator path used")
	}
}

// legacySetAside leaves exactly what 1.0.14-1.0.24 left after the
// device_revoked answer: credentials.removed.json, node-removed.json with
// code device_revoked, and a resolve history halted on device_revoked.
func legacySetAside(t *testing.T, n *crashNode) {
	t.Helper()
	p := filepath.Join(n.dir, "credentials.json")
	if err := os.Rename(p, connectivity.RemovedCredentialsPath(p)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(connectivity.NodeRemovedPath(p), []byte(`{"schema_version":1,"at":1,"code":"device_revoked"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.dir, "rotation-resolve.json"),
		[]byte(`{"version":1,"jkt":"k.x","attempts":3,"next_at":0,"halted":true,"last":"device_revoked"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A real removal under My nodes: the centre answers node_removed, the
// credentials are set aside, nothing more is sent, and only a new
// install code (init) starts over.
func TestRealRemovalStillSetsCredentialsAside(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	startIncident(t, n)
	if err := n.heartbeat(t); err != nil {
		t.Fatal(err)
	}
	n.dueForRotation(t)
	seq, _ := n.env.Watermark(t)
	n.env.RemoveNode(t)
	headers, err := n.tr.Headers("POST", n.env.Origin+licensing.HeartbeatPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.tr.Send(context.Background(), licensing.HeartbeatPayload{SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: "synthetic_heartbeat_challenge_900", LastSequence: seq}, headers)
	if err == nil || !strings.Contains(err.Error(), "node_removed") {
		t.Fatalf("heartbeat after removal: %v", err)
	}
	p := filepath.Join(n.dir, "credentials.json")
	if exists(p) || !exists(connectivity.RemovedCredentialsPath(p)) || n.creds.RemovedMarkerCode() != connectivity.NodeRemovedCode {
		t.Fatalf("not set aside: creds %v marker %q", exists(p), n.creds.RemovedMarkerCode())
	}
	for i := 0; i < 3; i++ {
		startIncident(t, n) // a fresh wire per restart
		n.env.Set(n.env.Now() + 3600)
		_, _ = n.sched.Step(context.Background())
		if e := n.wire.entries(); len(e) != 0 {
			t.Fatalf("a removed node kept talking: %v", e)
		}
	}
	st, err := agent.ComputeLocalStatus(n.creds, n.dir)
	if err != nil || st.State != "uninitialized" || *st.LockReason != connectivity.NodeRemovedCode || *st.NextAction != "reinstall" {
		t.Fatalf("status %+v %v", st, err)
	}
	if phase, err := n.creds.Initialize(); err != nil || phase != "new" || n.creds.NodeRemoved() {
		t.Fatalf("new install code: %s %v", phase, err)
	}
}

// A legacy set-aside of a node that WAS removed: the self-heal asks
// once, gets node_removed, rewrites the marker and never asks again.
func TestLegacySetAsideOfRemovedNodeFailsClosed(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	startIncident(t, n)
	if err := n.heartbeat(t); err != nil {
		t.Fatal(err)
	}
	n.dueForRotation(t)
	n.env.SetLicenseActive(false)
	_ = n.heartbeat(t)
	legacySetAside(t, n)
	n.env.RemoveNode(t)
	n.env.SetLicenseActive(true)
	startIncident(t, n)
	before := n.wire.count(licensing.TokenPath)
	if out, _ := n.sched.Step(context.Background()); out.State == connectivity.RotationReady {
		t.Fatalf("step: %+v", out)
	}
	if n.wire.count(licensing.TokenPath) != before+1 {
		t.Fatalf("asked %d times", n.wire.count(licensing.TokenPath)-before)
	}
	p := filepath.Join(n.dir, "credentials.json")
	if exists(p) || !exists(connectivity.RemovedCredentialsPath(p)) || n.creds.RemovedMarkerCode() != connectivity.NodeRemovedCode {
		t.Fatalf("fail closed: creds %v marker %q", exists(p), n.creds.RemovedMarkerCode())
	}
	if exists(filepath.Join(n.dir, "credentials.selfheal.json")) {
		t.Fatal("copy left")
	}
	for i := 0; i < 3; i++ {
		n.env.Set(n.env.Now() + 3600)
		startIncident(t, n) // a fresh wire per restart
		_, _ = n.sched.Step(context.Background())
		if e := n.wire.entries(); len(e) != 0 {
			t.Fatalf("asked again after node_removed: %v", e)
		}
	}
	if st, _ := agent.ComputeLocalStatus(n.creds, n.dir); *st.NextAction != "reinstall" {
		t.Fatalf("next_action %q", *st.NextAction)
	}
}
