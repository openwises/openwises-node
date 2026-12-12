// Package configchannel ports website/configuration_channel.py:
// the Linux Unix-socket configuration channel between the admin
// identity process and the customer identity process. Peer UIDs
// are checked in both directions, only allowlisted operations
// cross, and stored secrets never do.
package configchannel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"openwises/platform/internal/adminpages"
)

// MaxMessage caps one framed message, as in Python.
const MaxMessage = 65536

// RuntimeError is the adminpages layer's RuntimeError: channel
// failures raise it, and the admin boundary maps it to the
// plain 503, exactly as Python's RuntimeError propagates.
type RuntimeError = adminpages.RuntimeError

func runtimeErr(msg string) error { return adminpages.RuntimeErr(msg) }

func valueErr(msg string) error { return fmt.Errorf("%w: %s", adminpages.ErrValue, msg) }

func permissionErr(msg string) error {
	return fmt.Errorf("%w: %s", adminpages.ErrPermission, msg)
}

// peerUID reads SO_PEERCRED off a Unix connection.
func peerUID(conn net.Conn) (int, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, runtimeErr("Linux peer credentials required")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var ucred *syscall.Ucred
	var cerr error
	err = raw.Control(func(fd uintptr) {
		ucred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return int(ucred.Uid), nil
}

// sendMessage frames one compact JSON object plus a newline,
// with HTML escaping off (Python json.dumps keeps UTF-8 raw).
func sendMessage(w io.Writer, value map[string]any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	raw = append(raw, '\n')
	if len(raw) > MaxMessage {
		return valueErr("Configuration message too large")
	}
	_, err := w.Write(raw)
	return err
}

// receiveMessage reads one framed message, mirroring Python's
// receive(): EOF before the newline, an over-cap frame or bytes
// trailing the first newline are all errors.
func receiveMessage(r io.Reader) (map[string]any, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 4096)
	}
	var raw []byte
	for {
		chunk, err := br.ReadSlice('\n')
		raw = append(raw, chunk...)
		if len(raw) > MaxMessage {
			return nil, valueErr("Configuration message too large")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, valueErr("Incomplete configuration message")
		}
		break
	}
	if br.Buffered() > 0 {
		return nil, valueErr("Unexpected extra data")
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw[:len(raw)-1]))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil || out == nil {
		return nil, valueErr("Invalid configuration message")
	}
	return normalizeMap(out), nil
}

// normalizeMap converts decoded JSON numbers to the int64 /
// float64 shapes the Go service layers validate, recursively
// (Python's json gives int for integral numbers).
func normalizeMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = normalizeValue(v)
	}
	return out
}

func normalizeValue(v any) any {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		if f, err := t.Float64(); err == nil {
			return f
		}
		return t.String()
	case map[string]any:
		return normalizeMap(t)
	case []any:
		for i, item := range t {
			t[i] = normalizeValue(item)
		}
		return t
	default:
		return v
	}
}

// UnixTransport is the client half: one request per connection,
// the server's peer UID verified before anything is sent.
type UnixTransport struct {
	Path        string
	ExpectedUID int
}

// NewUnixTransport builds a transport for the socket at path,
// expecting the service to run as expectedUID.
func NewUnixTransport(path string, expectedUID int) *UnixTransport {
	return &UnixTransport{Path: path, ExpectedUID: expectedUID}
}

// Request implements adminpages.ManagedTransport.
func (t *UnixTransport) Request(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", t.Path)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	uid, err := peerUID(conn)
	if err != nil {
		return nil, err
	}
	if uid != t.ExpectedUID {
		return nil, permissionErr("Unexpected configuration service identity")
	}
	if err := sendMessage(conn, map[string]any{
		"operation": operation, "payload": payload, "actor": actor,
	}); err != nil {
		return nil, err
	}
	result, err := receiveMessage(bufio.NewReaderSize(conn, 4096))
	if err != nil {
		return nil, err
	}
	if failure := decodeManagementFailure(operation, result); failure != nil {
		return nil, failure
	}
	if len(result) == 2 && result["ok"] == false && result["error"] == "directory_changed" {
		return nil, &adminpages.DirectoryConflict{}
	}
	if operation == "accounts.set_status" && len(result) == 2 && result["ok"] == false && result["error"] == "account_changed" {
		return nil, &adminpages.AccountStatusConflict{}
	}
	if operation == "nodes.queue_action" && len(result) == 2 && result["ok"] == false && result["error"] == "queue_changed" {
		return nil, &adminpages.NodeQueueConflict{}
	}
	// Issue #18 S2: a typed auth settings validation failure is
	// accepted only for the operation this call sent (auth.save) and
	// only in its exact three-key shape with a whitelisted code; the
	// carrier is rebuilt locally from the code alone. Any other
	// failure shape stays the generic unavailable RuntimeError.
	if operation == "auth.save" {
		if _, hasCode := result["code"]; hasCode {
			if c, ok := decodeAuthSaveInvalid(result); ok {
				return nil, adminpages.NewAuthSettingsValidationError(c)
			}
			return nil, runtimeErr("Managed configuration operation failed")
		}
	}
	if result["ok"] != true {
		return nil, runtimeErr("Managed configuration operation failed")
	}
	res, ok := result["result"].(map[string]any)
	if len(result) != 2 || !ok {
		return nil, runtimeErr("Invalid configuration response")
	}
	return res, nil
}

var _ adminpages.ManagedTransport = (*UnixTransport)(nil)

// decodeAuthSaveInvalid accepts exactly {"ok":false,
// "error":"auth_settings_invalid","code":<known name>} and nothing
// else: extra or missing keys, non-bool ok, ok true, a non-string,
// empty, case-variant or unknown code all report false.
func decodeAuthSaveInvalid(result map[string]any) (adminpages.AuthSettingsCode, bool) {
	if len(result) != 3 {
		return 0, false
	}
	okVal, isBool := result["ok"].(bool)
	if !isBool || okVal {
		return 0, false
	}
	if e, isStr := result["error"].(string); !isStr || e != adminpages.AuthSettingsInvalidWireError {
		return 0, false
	}
	name, isStr := result["code"].(string)
	if !isStr {
		return 0, false
	}
	return adminpages.ParseAuthSettingsCode(name)
}
