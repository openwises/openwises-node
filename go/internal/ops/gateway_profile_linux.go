//go:build linux

package ops

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/gatewaybaseurl"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/runtimes"
)

// GatewayProfileResult is the gateway-env outcome (no key, no path).
type GatewayProfileResult struct {
	UserID  int64
	Written bool
	// Present: the block is in ~/.profile after the call (backfill done)
	Present bool
}

// WriteGatewayProfile writes the managed gateway block (base URL and the
// seat's own key) into the account's ~/.profile through
// runtimes.ApplyGatewayProfile, which rewrites only that block (node 1.0.35:
// Desktop native chat reads it; u_mk_* seats never had it because the web,
// not root, cannot write another account's home). The account must be the
// active DB user id/name pair and an existing system account.
func (a *AccountLocker) WriteGatewayProfile(ctx context.Context, id int64, name, baseURL, key string) (GatewayProfileResult, error) {
	result := GatewayProfileResult{UserID: id}
	if a == nil || a.db == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return result, ErrUnavailable
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status != "active" {
		return result, ErrAccountLockBinding
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	sys, e := ide.SystemUsername(name)
	if e != nil {
		return result, ErrAccountLockBinding
	}
	v, e := a.lookup(sys)
	if e != nil || v.name != sys || v.uid <= 0 || v.home == "" {
		return result, ErrAccountLockBinding
	}
	if _, e = runtimes.ApplyGatewayProfile(runtimes.GatewayProfileRequest{Home: v.home, OwnerUID: v.uid, OwnerGID: v.gid, BaseURL: baseURL, OwnKey: key}); e != nil {
		return result, e
	}
	result.Written = true
	return result, nil
}

// BackfillGatewayProfile (1.0.35, once per seat): an active seat made before
// the worker wrote ~/.profile gets the block from its own
// ~/.claude/settings.json (runtimes.BackfillGatewayProfile); skipped quietly
// when the block exists or the settings lack the values.
func (a *AccountLocker) BackfillGatewayProfile(ctx context.Context, id int64, name string) (GatewayProfileResult, error) {
	result := GatewayProfileResult{UserID: id}
	if a == nil || a.db == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return result, ErrUnavailable
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status != "active" {
		return result, ErrAccountLockBinding
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	sys, e := ide.SystemUsername(name)
	if e != nil {
		return result, ErrAccountLockBinding
	}
	v, e := a.lookup(sys)
	if e != nil || v.name != sys || v.uid <= 0 || v.home == "" {
		return result, ErrAccountLockBinding
	}
	w, e := runtimes.BackfillGatewayProfile(v.home, v.uid, v.gid)
	result.Written = w
	result.Present = runtimes.GatewayProfilePresent(v.home, v.uid, v.gid)
	return result, e
}

// GatewayHealResult is the gateway-heal outcome (no key, no path).
type GatewayHealResult struct {
	UserID int64
	runtimes.GatewayHeal
}

// gatewayModelsProbe asks GET <base>/v1/models with the seat own key, FROM
// the seat account: the moderation proxy ties a key to its owner's Linux
// account by the uid of the connecting socket (modproxy/origin.go; with
// 「只允许在工作区内调用 API」 enforced a call from any other account, root
// included, is refused), so the socket is created with the seat's fsuid.
// Only an in-machine base (loopback or private IP literal, plain http) is
// ever asked, so the key never leaves the machine; 0 = not asked or no answer.
func gatewayModelsProbe(uid int) runtimes.GatewayProbe {
	return func(base, key string) int {
		root, e := gatewaybaseurl.WorkspaceRoot(base)
		if e != nil || root != strings.TrimRight(base, "/") {
			return 0
		}
		req, e := http.NewRequest(http.MethodGet, root+"/v1/models", nil)
		if e != nil {
			return 0
		}
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
		tr := &http.Transport{Proxy: nil, DisableKeepAlives: true,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) { return dialAsAccount(addr, uid) }}
		c := &http.Client{Timeout: 15 * time.Second, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, e := c.Do(req)
		if e != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		return res.StatusCode
	}
}

// dialAsAccount opens a TCP connection to an IPv4 literal addr whose socket
// is owned by uid: the socket is created on a locked thread while that
// thread's fsuid is uid (a socket's owner is the creator's fsuid), then the
// fsuid is put back. A thread whose fsuid could not be restored is never
// reused (it stays locked and ends with the goroutine).
func dialAsAccount(addr string, uid int) (net.Conn, error) {
	ap, e := netip.ParseAddrPort(addr)
	if e != nil || !ap.Addr().Is4() || uid <= 0 {
		return nil, ErrUnavailable
	}
	type result struct {
		c net.Conn
		e error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		prev, _, _ := syscall.RawSyscall(syscall.SYS_SETFSUID, uintptr(uid), 0, 0)
		fd, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		syscall.RawSyscall(syscall.SYS_SETFSUID, prev, 0, 0)
		now, _, _ := syscall.RawSyscall(syscall.SYS_SETFSUID, prev, 0, 0) // returns the current value
		if now == prev {
			runtime.UnlockOSThread()
		}
		if e != nil {
			ch <- result{nil, e}
			return
		}
		tv := syscall.Timeval{Sec: 10}
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)
		if e = syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}); e != nil {
			syscall.Close(fd)
			ch <- result{nil, e}
			return
		}
		f := os.NewFile(uintptr(fd), "seat-gateway-probe")
		c, e := net.FileConn(f)
		f.Close()
		ch <- result{c, e}
	}()
	r := <-ch
	return r.c, r.e
}

// HealGatewayProfile (node 1.0.41, every pass): the seat ~/.profile block and
// settings.json are compared with baseURL, the node single seat gateway
// address; a missing or wrong block is rewritten (runtimes.HealGatewayProfile).
// Same binding rules as WriteGatewayProfile.
func (a *AccountLocker) HealGatewayProfile(ctx context.Context, id int64, name, baseURL string, probe bool) (GatewayHealResult, error) {
	result := GatewayHealResult{UserID: id}
	if a == nil || a.db == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return result, ErrUnavailable
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status != "active" {
		return result, ErrAccountLockBinding
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	sys, e := ide.SystemUsername(name)
	if e != nil {
		return result, ErrAccountLockBinding
	}
	v, e := a.lookup(sys)
	if e != nil || v.name != sys || v.uid <= 0 || v.home == "" {
		return result, ErrAccountLockBinding
	}
	var p runtimes.GatewayProbe
	if probe {
		p = gatewayModelsProbe(v.uid)
	}
	result.GatewayHeal, e = runtimes.HealGatewayProfile(v.home, v.uid, v.gid, baseURL, p)
	return result, e
}
