// Package gateway is the Go port of platform/app/gateway.py: the one place that
// talks to the native gateway CLI.
//
// Output formats are the gateway's own (checked against the binary, not docs):
//
//	gateway-key add <name>        prints only the new secret
//	gateway-key list              a table aligned with 2+ spaces: ID NAME STATE ...
//	gateway-key limit <id> list   "Tokens  N used of M, ..." blocks, one per limit,
//	                              or "<name>: no limit"
//	gateway-key remove <id>       "Key not found" (exit 1) when already gone
//
// Quota-safety pins (unchanged from Python): every limit in a replacement is
// validated before the first CLI call (NaN/Inf, sub-cent, non-integral tokens
// and out-of-range values are rejected with zero CLI calls); limit updates
// update matching periods in place and stage additions before removals, so a
// key is never left uncapped; a key whose five slots are full is never
// disabled to make room.
package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Error is Python's GatewayError. Msg is the exact (Chinese or English) text.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

// ValueError is a Python ValueError raised by validation before any CLI call.
type ValueError struct{ Msg string }

func (e *ValueError) Error() string { return e.Msg }

func gwErr(format string, a ...any) error { return &Error{Msg: fmt.Sprintf(format, a...)} }
func valErr(msg string) error             { return &ValueError{Msg: msg} }

// IsGatewayError reports whether err is a GatewayError.
func IsGatewayError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// Result is one finished CLI process.
type Result struct {
	Stdout, Stderr string
	Code           int
}

// ErrNotFound and ErrTimeout are returned by an Executor for a missing
// executable and an expired timeout (Python FileNotFoundError/TimeoutExpired).
var (
	ErrNotFound = errors.New("executable not found")
	ErrTimeout  = errors.New("timed out")
)

// Executor runs one CLI process (subprocess.run with capture_output/text).
type Executor interface {
	Exec(cmd []string, stdin *string, timeout time.Duration) (Result, error)
}

// OSExecutor runs real processes.
type OSExecutor struct{}

// Exec implements Executor.
func (OSExecutor) Exec(cmd []string, stdin *string, timeout time.Duration) (Result, error) {
	path, err := exec.LookPath(cmd[0])
	if err != nil {
		return Result{}, ErrNotFound
	}
	c := exec.Command(path, cmd[1:]...)
	// the one store, named, whatever this process's XDG_* (store.go)
	c.Env = withStore(os.Environ())
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if stdin != nil {
		c.Stdin = strings.NewReader(*stdin)
	}
	if err := c.Start(); err != nil {
		return Result{}, ErrNotFound
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err = <-done:
	case <-time.After(timeout):
		_ = c.Process.Kill()
		<-done
		return Result{}, ErrTimeout
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return Result{}, err
		}
		code = ee.ExitCode()
	}
	return Result{Stdout: out.String(), Stderr: errb.String(), Code: code}, nil
}

// Client is the gateway CLI with its configuration (settings().gateway_cmd and
// gateway_timeout in Python). The zero hooks use the real OS.
type Client struct {
	Cmd     []string
	Timeout time.Duration
	Exec    Executor
	// Today returns the local date for usage_daily (date.today()).
	Today func() time.Time
	// Getenv and Home back scan_env_keys/scan_importable (os.environ, ~).
	Getenv func(string) string
	Home   func() string
	// NewSecret overrides new_secret (tests only).
	NewSecret func() string

	usageHook    func(keyID string, strict bool) ([]LimitUsage, error)
	listKeysHook func() ([]KeyRow, error)
}

func (c *Client) listKeys() ([]KeyRow, error) {
	if c.listKeysHook != nil {
		return c.listKeysHook()
	}
	return c.ListKeys()
}

// NewClient returns a Client for an argv prefix such as ["openwises-gateway"].
func NewClient(cmd []string, timeout time.Duration) *Client {
	return &Client{Cmd: append([]string(nil), cmd...), Timeout: timeout, Exec: OSExecutor{}}
}

func (c *Client) exec() Executor {
	if c.Exec == nil {
		return OSExecutor{}
	}
	return c.Exec
}

// Run is gateway.run(*args, stdin=...): stdout, or a GatewayError carrying the
// CLI's stderr (or stdout) text.
func (c *Client) Run(args []string, stdin *string) (string, error) {
	cmd := append(append([]string(nil), c.Cmd...), args...)
	r, err := c.exec().Exec(cmd, stdin, c.Timeout)
	switch {
	case errors.Is(err, ErrNotFound):
		return "", gwErr("gateway CLI not found: %s", cmd[0])
	case errors.Is(err, ErrTimeout):
		return "", gwErr("gateway CLI timed out: %s", strings.Join(args, " "))
	case err != nil:
		return "", err
	}
	if r.Code != 0 {
		msg := r.Stderr
		if msg == "" {
			msg = r.Stdout
		}
		msg = PyStrip(msg)
		if msg == "" {
			msg = fmt.Sprintf("exit %d", r.Code)
		}
		return "", &Error{Msg: msg}
	}
	return r.Stdout, nil
}

func (c *Client) run(args ...string) (string, error) { return c.Run(args, nil) }

var (
	reSpaces2  = regexp.MustCompile(`[` + PySpace + `]{2,}`)
	reASCII2Sp = regexp.MustCompile(` {2,}`)
)

// Row is a Python dict built by dict(zip(head, cells)): ordered, later
// duplicate keys overwrite earlier values in place.
type Row struct {
	Keys   []string
	Values []string
}

// Get returns the value for k and whether it is present.
func (r Row) Get(k string) (string, bool) {
	for i, key := range r.Keys {
		if key == k {
			return r.Values[i], true
		}
	}
	return "", false
}

func (r *Row) set(k, v string) {
	for i, key := range r.Keys {
		if key == k {
			r.Values[i] = v
			return
		}
	}
	r.Keys, r.Values = append(r.Keys, k), append(r.Values, v)
}

func zipRow(head, cells []string) Row {
	var r Row
	for i := 0; i < len(head) && i < len(cells); i++ {
		r.set(head[i], cells[i])
	}
	return r
}

// Table is gateway._table: rows of a 2+-whitespace aligned table.
func Table(text string) []Row {
	var lines []string
	for _, l := range PySplitlines(text) {
		if PyStrip(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return []Row{}
	}
	head := reSpaces2.Split(PyStrip(lines[0]), -1)
	out := []Row{}
	for _, l := range lines[1:] {
		out = append(out, zipRow(head, reSpaces2.Split(PyStrip(l), -1)))
	}
	return out
}

// KeyRow is one gateway key.
type KeyRow struct {
	ID, Name, State string
	Raw             Row
}

var (
	keyColumns = []string{"ID", "NAME", "STATE", "GATEWAY KEY", "LIMIT", "MODELS", "ACCOUNTS"}
	reKeyID    = regexp.MustCompile(`^[a-f0-9]{24}$`)
	errKeys    = &Error{Msg: "Gateway keys could not be verified."}
)

// ListKeys is gateway.list_keys: a complete identity list, or an unavailable
// error before reconciliation. The installed-native format uses
// character-aligned columns; rows are cut at the header's column offsets.
// The table and stderr can contain key material, so no detail is returned.
func (c *Client) ListKeys() ([]KeyRow, error) {
	text, err := c.run("gateway-key", "list")
	if err != nil {
		return nil, errKeys
	}
	rows, ok := parseKeyList(text)
	if !ok {
		return nil, errKeys
	}
	return rows, nil
}

func parseKeyList(text string) ([]KeyRow, bool) {
	var lines [][]rune
	for _, l := range PySplitlines(text) {
		if l != "" {
			lines = append(lines, []rune(l))
		}
	}
	if len(lines) == 0 {
		return nil, false
	}
	header := strings.TrimRight(string(lines[0]), " ")
	got := reASCII2Sp.Split(header, -1)
	if len(got) != len(keyColumns) {
		return nil, false
	}
	for i := range got {
		if got[i] != keyColumns[i] {
			return nil, false
		}
	}
	hr := []rune(header)
	starts, pos := []int{}, 0
	for _, col := range keyColumns {
		i := runeIndex(hr, []rune(col), pos)
		if i < 0 {
			return nil, false
		}
		starts = append(starts, i)
		pos = i + len([]rune(col))
	}
	if starts[0] != 0 {
		return nil, false
	}
	result := []KeyRow{}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, line := range lines[1:] {
		if len(line) <= starts[len(starts)-1] {
			return nil, false
		}
		for _, ch := range line {
			if ch < 32 || ch == 127 {
				return nil, false
			}
		}
		cells := []string{}
		for i, start := range starts {
			var seg string
			if i+1 < len(starts) {
				seg = string(line[start:starts[i+1]])
				if !strings.HasSuffix(seg, "  ") {
					return nil, false
				}
			} else {
				seg = string(line[start:])
			}
			v := strings.TrimRight(seg, " ")
			if v == "" || v != pyLstrip(v) {
				return nil, false
			}
			cells = append(cells, v)
		}
		raw := zipRow(keyColumns, cells)
		id, name, state := cells[0], cells[1], cells[2]
		if !reKeyID.MatchString(id) || state != "enabled" || ids[id] || names[name] {
			return nil, false
		}
		ids[id], names[name] = true, true
		result = append(result, KeyRow{ID: id, Name: name, State: state, Raw: raw})
	}
	return result, true
}

func pyLstrip(s string) string { return strings.TrimLeftFunc(s, IsPySpace) }

func runeIndex(h, n []rune, from int) int {
	for i := from; i+len(n) <= len(h); i++ {
		if string(h[i:i+len(n)]) == string(n) {
			return i
		}
	}
	return -1
}

// FindKey is gateway.find_key: the last key with this name, or nil.
func (c *Client) FindKey(name string) (*KeyRow, error) {
	rows, err := c.listKeys()
	if err != nil {
		return nil, err
	}
	var found *KeyRow
	for i := range rows {
		if rows[i].Name == name {
			found = &rows[i]
		}
	}
	return found, nil
}

// NewSecretValue is gateway.new_secret: key values are made here, not by the
// gateway (it refuses to take back one it made, and restoring needs the value).
func NewSecretValue() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "sk-apl-" + hex.EncodeToString(b)
}

func (c *Client) newSecret() string {
	if c.NewSecret != nil {
		return c.NewSecret()
	}
	return NewSecretValue()
}

// AddKey creates a key with this value (a new one when secret is "") and
// returns (key_id, secret).
func (c *Client) AddKey(name, secret string) (string, string, error) {
	k, err := c.FindKey(name)
	if err != nil {
		return "", "", err
	}
	if k != nil {
		return "", "", gwErr("a gateway key named %s already exists", pyRepr(name))
	}
	if secret == "" {
		secret = c.newSecret()
	}
	in := secret + "\n"
	if _, err := c.Run([]string{"gateway-key", "add", name, "--key", "-"}, &in); err != nil {
		return "", "", err
	}
	k, err = c.FindKey(name)
	if err != nil {
		return "", "", err
	}
	if k == nil {
		return "", "", gwErr("gateway key %s was not created", pyRepr(name))
	}
	return k.ID, secret, nil
}

// RemoveKey is idempotent: a key already gone is fine.
func (c *Client) RemoveKey(keyID string) error {
	_, err := c.run("gateway-key", "remove", keyID)
	if err != nil && IsGatewayError(err) && !strings.Contains(strings.ToLower(err.Error()), "not found") {
		return err
	}
	if err != nil && !IsGatewayError(err) {
		return err
	}
	return nil
}

// SetModels is gateway.set_models: an empty pattern list means "all".
func (c *Client) SetModels(keyID string, patterns []string) error {
	if len(patterns) == 0 {
		patterns = []string{"all"}
	}
	_, err := c.run(append([]string{"gateway-key", "models", keyID}, patterns...)...)
	return err
}

// pyRepr is repr(str) for the printable names used in messages.
func pyRepr(s string) string {
	q := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = `"`
	}
	var b strings.Builder
	b.WriteString(q)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case string(r) == q:
			b.WriteString(`\` + q)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 32 || r == 127:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(q)
	return b.String()
}

func (c *Client) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}
