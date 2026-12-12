package upstreamauth

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"openwises/platform/internal/legacybrand"
)

// MaxResponseBytes is the source 2 MiB native response bound.
// LegacyNativeCLIName is the installed native gateway CLI file name on running
// instances. It is an on-disk name shared with Python and the installer, so it
// keeps the legacy spelling until the binary is renamed in lockstep at cutover.
const LegacyNativeCLIName = legacybrand.GatewayCLIName

// NodeCLIName is the gateway CLI file name on nodes installed by the
// one-command installer (/usr/local/bin/openwises-gateway).
const NodeCLIName = "openwises-gateway"

const MaxResponseBytes = 2 * 1024 * 1024

var (
	signinIDPath   = regexp.MustCompile(`^/api/signin/[a-zA-Z0-9_-]{8,128}$`)
	signinIDAction = regexp.MustCompile(`^/api/signin/[a-zA-Z0-9_-]{8,128}/(?:cancel|callback)$`)
)

// NativeBridge is the source NativeBridge: the loopback-only native control
// process (`<cli> web --addr 127.0.0.1:<port> --no-open`, ephemeral
// OPENWISES_GATEWAY_WEB_KEY) and its authenticated HTTP transport.
type NativeBridge struct {
	// GatewayCmd returns settings().gateway_cmd.
	GatewayCmd func() []string
	// StartTimeout is the source 12-second sign-in deadline; HTTPTimeout the
	// 15-second socket timeout; RetryDelay the 0.1-second retry sleep.
	StartTimeout, HTTPTimeout, RetryDelay time.Duration

	mu     sync.Mutex
	proc   *process
	port   int
	cookie string
}

type process struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *process) running() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// NewNativeBridge returns a stopped bridge.
func NewNativeBridge(gatewayCmd func() []string) *NativeBridge {
	return &NativeBridge{GatewayCmd: gatewayCmd, StartTimeout: 12 * time.Second,
		HTTPTimeout: 15 * time.Second, RetryDelay: 100 * time.Millisecond}
}

// Allowed is the source transport allowlist (no arbitrary proxy path, no
// external URL, never the native credential import route).
func Allowed(method, path string) bool {
	ok := method == "GET" && path == "/api/providers" ||
		method == "GET" && signinIDPath.MatchString(path) ||
		method == "POST" && (path == "/api/signin" || path == "/api/plugin-signin" || path == "/api/plugin-signin/prompt") ||
		method == "POST" && signinIDAction.MatchString(path)
	return ok && !strings.HasPrefix(path, "/api/signin/import")
}

// Request is the source request(): allowlist, running-process check, then
// the authenticated loopback call.
func (b *NativeBridge) Request(method, path string, payload *Object) (*Object, error) {
	if !Allowed(method, path) {
		return nil, authErr("不支持的认证操作。")
	}
	b.mu.Lock()
	running, port, cookie := b.proc.running(), b.port, b.cookie
	b.mu.Unlock()
	if !running {
		return nil, authErr("原生认证服务未启动，请先加载认证方式。")
	}
	res, _, err := b.http(port, cookie, method, path, payload, false, true)
	return res, err
}

// formEncode is urllib.parse.urlencode over ordered pairs.
func formEncode(o *Object) string {
	parts := make([]string, 0, o.Len())
	for _, k := range o.keys {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(pyStr(o.vals[k])))
	}
	return strings.Join(parts, "&")
}

type deadlineConn struct {
	net.Conn
	d time.Duration
}

func (c deadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.d))
	return c.Conn.Read(p)
}

func (c deadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.d))
	return c.Conn.Write(p)
}

var errConnect = errors.New("connect")

// http is the source _http. It writes the exact request bytes CPython
// http.client sends; authenticated=false is the sign-in exchange that
// returns the new cookie header.
func (b *NativeBridge) http(port int, cookie, method, path string, payload *Object, form, authenticated bool) (*Object, string, error) {
	if port == 0 {
		return nil, "", authErr("原生认证服务未启动。")
	}
	origin := "http://127.0.0.1:" + strconv.Itoa(port)
	var hdr bytes.Buffer
	if authenticated && cookie == "" {
		return nil, "", authErr("原生认证服务尚未就绪。")
	}
	var body []byte
	hasBody := payload != nil
	ctype := ""
	if hasBody {
		if form {
			body = []byte(formEncode(payload))
			ctype = "application/x-www-form-urlencoded"
		} else {
			body = []byte(Dumps(payload))
			ctype = "application/json"
		}
	}
	hdr.WriteString(method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + strconv.Itoa(port) + "\r\nAccept-Encoding: identity\r\n")
	if hasBody {
		hdr.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	} else if method == "POST" || method == "PUT" || method == "PATCH" {
		hdr.WriteString("Content-Length: 0\r\n")
	}
	hdr.WriteString("Origin: " + origin + "\r\n")
	if authenticated {
		hdr.WriteString("Cookie: " + cookie + "\r\n")
	}
	if hasBody {
		hdr.WriteString("Content-Type: " + ctype + "\r\n")
	}
	hdr.WriteString("\r\n")
	hdr.Write(body)

	fail := authErr("无法连接原生认证服务。")
	timeout := b.HTTPTimeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), timeout)
	if err != nil {
		return nil, "", fail
	}
	conn := deadlineConn{raw, timeout}
	defer raw.Close()
	if _, err := conn.Write(hdr.Bytes()); err != nil {
		return nil, "", fail
	}
	req, _ := http.NewRequest(method, origin+path, nil)
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, "", fail
	}
	defer resp.Body.Close()
	count := 0
	for _, vs := range resp.Header {
		count += len(vs)
	}
	if count > 100 { // http.client: "got more than 100 headers"
		return nil, "", fail
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, "", fail
	}
	if len(data) > MaxResponseBytes {
		return nil, "", authErr("原生认证响应过大。")
	}
	if !authenticated {
		jar := NewCookieJar()
		for _, v := range resp.Header.Values("Set-Cookie") {
			if err := jar.Load(v); err != nil {
				return nil, "", err
			}
		}
		if (resp.StatusCode != 302 && resp.StatusCode != 303) || jar.Empty() {
			return nil, "", fail
		}
		return NewObject(), jar.Header(), nil
	}
	if resp.StatusCode == 204 {
		return NewObject(), "", nil
	}
	if resp.StatusCode != 200 {
		return nil, "", authErr("原生认证操作失败，请核对状态后重试。")
	}
	parsed, err := LoadsBytes(data)
	if err != nil {
		if pe, ok := err.(*PyError); ok && pe.Type == "RecursionError" {
			return nil, "", err // not a ValueError in the source: propagates
		}
		return nil, "", fail
	}
	obj, ok := parsed.(*Object)
	if !ok {
		return nil, "", authErr("原生认证响应无效。")
	}
	return obj, "", nil
}

// Start is the explicit admin action that starts the native control process
// and signs in with the ephemeral web key. It never starts a vendor sign-in.
func (b *NativeBridge) Start() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.proc.running() {
		return nil
	}
	cmd := b.GatewayCmd()
	if len(cmd) != 1 || (filepath.Base(cmd[0]) != LegacyNativeCLIName && filepath.Base(cmd[0]) != NodeCLIName) {
		return authErr("认证需要与网关同一用户环境的原生 CLI。")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	key := TokenURLSafe(32)
	env := make([]string, 0, len(os.Environ())+1)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "OPENWISES_GATEWAY_WEB_KEY=") {
			env = append(env, e)
		}
	}
	env = append(env, "OPENWISES_GATEWAY_WEB_KEY="+key)
	c := exec.Command(cmd[0], "web", "--addr", "127.0.0.1:"+strconv.Itoa(b.port), "--no-open")
	c.Env = env
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err == nil {
		p := &process{cmd: c, done: make(chan struct{})}
		go func() { _ = c.Wait(); close(p.done) }()
		b.proc = p
		deadline := time.Now().Add(b.StartTimeout)
		for time.Now().Before(deadline) {
			if !p.running() {
				break
			}
			_, ck, err := b.http(b.port, "", "POST", "/_openwises-gateway/sign-in", Obj("key", key, "back", "/"), true, false)
			if err == nil {
				b.cookie = ck
				return nil
			}
			if _, ok := err.(*AuthError); !ok {
				return err // e.g. CookieError: propagates in the source too
			}
			time.Sleep(b.RetryDelay)
		}
	}
	b.closeLocked()
	return authErr("原生认证服务启动失败；未开始账号授权。")
}

// Close stops the native process (SIGTERM, then SIGKILL after 3 seconds)
// and forgets the port and cookie (source atexit hook).
func (b *NativeBridge) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeLocked()
}

func (b *NativeBridge) closeLocked() {
	p := b.proc
	b.proc, b.cookie, b.port = nil, "", 0
	if p.running() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
}
