//go:build linux

package instanceweb

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as the fake worker: with OPENWISES_FAKE_OPS_WORKER
// set it reads the frame, records it and answers according to
// OPENWISES_FAKE_OPS_MODE.
func TestMain(m *testing.M) {
	if mode := os.Getenv("OPENWISES_FAKE_OPS_WORKER"); mode != "" {
		os.Exit(fakeOpsWorker(mode))
	}
	os.Exit(m.Run())
}

func fakeOpsWorker(rec string) int {
	frame, _ := io.ReadAll(os.Stdin) // returns only once the caller closes stdin
	args := strings.Join(os.Args[1:], " ")
	note := ""
	if dbPath := os.Getenv("OPENWISES_FAKE_OPS_DB"); dbPath != "" {
		var f struct {
			UserID int64 `json:"user_id"`
		}
		json.Unmarshal(frame, &f)
		if db, err := sql.Open("sqlite", "file:"+dbPath); err == nil {
			var st string
			db.QueryRow("SELECT status FROM users WHERE id=?", f.UserID).Scan(&st)
			db.Close()
			note = "\nstatus=" + st
		}
	}
	os.WriteFile(rec, []byte(args+"\n"+string(frame)+note), 0o600)
	switch os.Getenv("OPENWISES_FAKE_OPS_MODE") {
	case "ok", "okstatus":
		os.Stdout.WriteString(`{"protocol":"openwises-ops-account-v1","ok":true,"result":{"Complete":true}}` + "\n")
		return 0
	case "refuse":
		os.Stdout.WriteString(`{"protocol":"openwises-ops-account-v1","ok":false,"error":"existing_root_context_required"}` + "\n")
		return 1
	case "incomplete":
		os.Stdout.WriteString(`{"protocol":"openwises-ops-account-v1","ok":false,"error":"operation_incomplete_inspect_before_retry","result":{}}` + "\n")
		return 1
	case "garbage":
		os.Stdout.WriteString(`{"protocol":"openwises-ops-account-v1","ok":true,"extra":1}`)
		return 0
	case "sleep":
		time.Sleep(5 * time.Second)
	}
	return 3
}

func fakeWorker(t *testing.T, mode string) (*OpsWorker, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(self)
	sum := sha256.Sum256(b)
	rec := filepath.Join(t.TempDir(), "frame")
	t.Setenv("OPENWISES_FAKE_OPS_WORKER", rec)
	t.Setenv("OPENWISES_FAKE_OPS_MODE", mode)
	// the worker env is reset to PATH/LANG; pass the fake switches through
	// /usr/bin/env as the (test-only) launcher.
	w := &OpsWorker{Path: self, SHA256: hex.EncodeToString(sum[:]), DataDir: "/srv/data",
		Launcher: []string{"/usr/bin/env", "OPENWISES_FAKE_OPS_WORKER=" + rec, "OPENWISES_FAKE_OPS_MODE=" + mode}, Timeout: 2 * time.Second}
	return w, rec
}

func TestOpsWorkerFrameAndOK(t *testing.T) {
	w, rec := fakeWorker(t, "ok")
	res, err := w.Run(context.Background(), "install-public-key", 7, "alice", "ssh-ed25519 AAAA k")
	if err != nil {
		t.Fatal(err)
	}
	if string(res) != `{"Complete":true}` {
		t.Fatalf("result %s", res)
	}
	got, _ := os.ReadFile(rec)
	lines := strings.SplitN(string(got), "\n", 2)
	if lines[0] != "--openwises-data-dir /srv/data" {
		t.Fatalf("argv %q", lines[0])
	}
	var frame map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &frame); err != nil {
		t.Fatal(err)
	}
	if frame["protocol"] != "openwises-ops-account-v1" || frame["action"] != "install-public-key" ||
		frame["user_id"] != float64(7) || frame["username"] != "alice" || frame["public_key"] != "ssh-ed25519 AAAA k" || len(frame) != 5 {
		t.Fatalf("frame %v", frame)
	}
	// lock carries no public_key field
	if _, err := w.Run(context.Background(), "lock", 7, "alice", ""); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(rec)
	if strings.Contains(string(got), "public_key") {
		t.Fatalf("lock frame has public_key: %s", got)
	}
}

func TestOpsWorkerRefusalsAndFailures(t *testing.T) {
	for mode, want := range map[string]OpsWorkerError{
		"refuse":     {Code: "existing_root_context_required"},
		"incomplete": {Code: "operation_incomplete_inspect_before_retry", Unknown: true},
		"garbage":    {Code: "worker_response_invalid", Unknown: true},
		"sleep":      {Code: "worker_timeout", Unknown: true},
	} {
		w, _ := fakeWorker(t, mode)
		_, err := w.Run(context.Background(), "lock", 1, "alice", "")
		var we *OpsWorkerError
		if !errors.As(err, &we) || *we != want {
			t.Errorf("%s: %v, want %+v", mode, err, want)
		}
	}
}

func TestOpsWorkerSHAPinnedBeforeEveryExec(t *testing.T) {
	w, rec := fakeWorker(t, "ok")
	w.SHA256 = strings.Repeat("0", 64)
	_, err := w.Run(context.Background(), "lock", 1, "alice", "")
	var we *OpsWorkerError
	if !errors.As(err, &we) || we.Code != "worker_binary_sha256_mismatch" {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(rec); err == nil {
		t.Fatal("worker ran despite sha mismatch")
	}
	w.Path = "relative/worker"
	if _, err := w.Run(context.Background(), "lock", 1, "alice", ""); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestWireOpsWorkerSeams(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	w, rec := fakeWorker(t, "ok")
	e := WireEnforcer(a, EnforceWiring{})
	if err := WireOpsWorker(a, w, e); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.Accounts.(wireWorkerAccounts); !ok {
		t.Fatalf("Accounts %T", e.Accounts)
	}
	if err := a.usrHost().LockUser(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(rec)
	if !strings.Contains(string(got), `"action":"lock","user_id":1,"username":"alice"`) {
		t.Fatalf("frame %s", got)
	}
	if err := a.ideDeps().host.InstallPubkey(context.Background(), "alice", "ssh-ed25519 AAAA x"); err != nil {
		t.Fatal(err)
	}
	if err := a.usrHost().LockUser(context.Background(), "nobody"); err == nil {
		t.Fatal("unknown user accepted")
	}
	// unchanged seams keep their previous behaviour
	if err := a.usrHost().StopIDE(context.Background(), "alice"); err == nil {
		t.Fatal("StopIDE should remain unwired")
	}
}
