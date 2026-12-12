//go:build linux

package configchannel_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/configchannel"
)

// Exercise SO_PEERCRED with a real second OS identity, without changing users,
// groups, application paths, or any production permission. The root server
// owns only synthetic fixture data and a disposable test directory. /opt is
// executable on the Linux test host; /run is mounted noexec there.
func TestManagementActualDistinctUIDBoundary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root only to launch a disposable distinct-UID test child")
	}
	base, err := os.MkdirTemp("/opt", "ow-config-uid-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o711); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	binary := filepath.Join(base, "test-child")
	out, err := os.OpenFile(binary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatal("test helper copy failed")
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(base, "socket")
	if err := os.Mkdir(private, 0o710); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(private, 0, 65534); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	f.dir = private
	owner := &feedbackWireOwner{db: f.a.DB()}
	f.business.Feedback = owner
	_, path := f.serve(t, "management.sock", 65534)
	if err := os.Chown(path, 0, 65534); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "-test.run=^TestManagementDistinctUIDChild$", "-test.count=1", "-test.timeout=15s")
	child.Env = []string{"OW_CONFIG_UID_HELPER=1", "OW_CONFIG_UID_SOCKET=" + path}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("distinct-UID helper failed: %v %s", err, output)
	}
	if owner.count() != 1 {
		t.Fatal("distinct-UID authorized fixed dispatch did not execute exactly once")
	}
	if _, err := configchannel.NewUnixTransport(path, 0).Request(ctx, "feedback.read", map[string]any{}, "real-admin"); err == nil || owner.count() != 1 {
		t.Fatal("server accepted the root client instead of its explicitly allowed second UID")
	}
}

func TestManagementDistinctUIDChild(t *testing.T) {
	if os.Getenv("OW_CONFIG_UID_HELPER") != "1" {
		return
	}
	if os.Geteuid() != 65534 || os.Getegid() != 65534 {
		t.Fatal("helper did not run under its actual independent UID")
	}
	path := os.Getenv("OW_CONFIG_UID_SOCKET")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := configchannel.NewUnixTransport(path, 0).Request(ctx, "feedback.read", map[string]any{}, "real-admin"); err != nil {
		t.Fatal("allowed independent UID could not use the authenticated management capability")
	}
	if _, err := configchannel.NewUnixTransport(path, 65534).Request(ctx, "feedback.read", map[string]any{}, "real-admin"); err == nil {
		t.Fatal("client accepted an unexpected server UID")
	}
}
