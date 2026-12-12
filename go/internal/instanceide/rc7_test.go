//go:build linux

package instanceide

import (
	"fmt"
	"strings"
	"testing"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

func TestWireRC7AllOff(t *testing.T) {
	a := rc4App(t)
	t.Cleanup(func() { instanceweb.IdeSetOwnPasswordJob(a, nil); instanceweb.UsrSetAdminIDEService(a, nil) })
	if err := WireRC7(a, ConfigFor(a), RC7Options{}); err != nil {
		t.Fatal(err)
	}
}

// Unpinned, mismatched or wrong binaries refuse to start.
func TestWireRC7RefusesUnpinned(t *testing.T) {
	a := rc4App(t)
	t.Cleanup(func() { instanceweb.IdeSetOwnPasswordJob(a, nil); instanceweb.UsrSetAdminIDEService(a, nil) })
	job, sum := writeArtifact(t, "job", "not the job")
	for name, o := range map[string]RC7Options{
		"own: no path":       {OwnPasswordJob: true, OwnPasswordJobSHA: sum, OwnPasswordConfigPath: "/nonexistent/c.json"},
		"own: not the job":   {OwnPasswordJob: true, OwnPasswordJobPath: job, OwnPasswordJobSHA: sum, OwnPasswordConfigPath: "/nonexistent/c.json"},
		"own: sha mismatch":  {OwnPasswordJob: true, OwnPasswordJobPath: job, OwnPasswordJobSHA: strings.Repeat("0", 64)},
		"svc: no path":       {ServiceJob: true, ServiceJobSHA: sum, ServiceConfigPath: "/nonexistent/c.json"},
		"svc: not the job":   {ServiceJob: true, ServiceJobPath: job, ServiceJobSHA: sum, ServiceConfigPath: "/nonexistent/c.json"},
		"svc: sha mismatch":  {ServiceJob: true, ServiceJobPath: job, ServiceJobSHA: strings.Repeat("0", 64)},
		"svc: relative path": {ServiceJob: true, ServiceJobPath: "job", ServiceJobSHA: sum},
	} {
		if err := WireRC7(a, ConfigFor(a), o); err == nil {
			t.Fatalf("%s: wired", name)
		}
	}
}

func TestJobErr(t *testing.T) {
	for in, want := range map[error]string{
		fmt.Errorf("x: %w", ide.ErrAdminResetAuthorization): "请重新登录管理员账号。",
		ide.ErrPasswordReauthentication:                     ide.ErrPasswordReauthentication.Error(),
		ide.ErrOwnPasswordConfirmation:                      "两次输入的 IDE 密码不一致",
		ide.ErrServiceJobUnknown:                            ide.ErrServiceJobUnknown.Error(),
		ide.ErrDisabled:                                     "服务器当前未开放网页 IDE",
	} {
		if got := jobErr(in); got == nil || got.Error() != want {
			t.Errorf("jobErr(%v) = %v, want %q", in, got, want)
		}
	}
	if jobErr(nil) != nil {
		t.Fatal("nil")
	}
}
