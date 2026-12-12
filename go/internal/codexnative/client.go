// Package codexnative speaks the existing newline-delimited Codex app-server
// configuration protocol over a transport already owned by the runtime owner.
// It starts no process, reads no files, grants no ownership, and signs no marker.
package codexnative

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/codexdefaults"
)

const MaxFrameBytes = 4 * 1024 * 1024 //actual Python codex_runtime.MAX_FILE
const ProviderID = "openwises"        // OpenWises provider entry in the user Codex configuration
var (
	ErrDisabled       = errors.New("codexnative: disabled")
	ErrInput          = errors.New("codexnative: invalid server input")
	ErrState          = errors.New("codexnative: invalid client state")
	ErrClosed         = errors.New("codexnative: transport closed")
	ErrProtocol       = errors.New("codexnative: invalid protocol response")
	ErrTransport      = errors.New("codexnative: transport failed")
	ErrRejected       = errors.New("codexnative: native configuration rejected")
	ErrVersion        = errors.New("codexnative: fresh native user-layer version required")
	ErrOutcomeUnknown = errors.New("codexnative: write outcome unknown; do not replay")
)

// Workspace is constructor-only, fixed by the trusted runtime owner. It is not
// a file-write path or a claim that this client has verified filesystem ownership.
// Transport ownership transfers on successful New. Close must unblock its reads
// and writes (as real pipes/net.Conn do); a non-cooperating implementation cannot
// provide a general cancellable-io guarantee. No launcher/executable API exists.
type Options struct {
	Enabled   bool
	Workspace string
	Timeout   time.Duration
}
type Client struct {
	stream      io.ReadWriteCloser
	reader      *bufio.Reader
	workspace   string
	timeout     time.Duration
	enabled     bool
	gate        chan struct{}
	closed      atomic.Bool
	closeOnce   sync.Once
	closeErr    error
	initialized bool
	nextID      uint64
	generation  uint64
	lastVersion string
	used        bool
}

func New(stream io.ReadWriteCloser, opts *Options) (*Client, error) {
	if stream == nil {
		return nil, ErrInput
	}
	v := reflect.ValueOf(stream)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if v.IsNil() {
			return nil, ErrInput
		}
	}
	var o Options
	if opts != nil {
		o = *opts
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	if o.Timeout < 0 || o.Timeout > time.Minute || !utf8.ValidString(o.Workspace) || len(o.Workspace) > 4096 || !path.IsAbs(o.Workspace) || path.Clean(o.Workspace) != o.Workspace || strings.IndexFunc(o.Workspace, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return nil, ErrInput
	}
	return &Client{stream: stream, reader: bufio.NewReader(stream), workspace: o.Workspace, timeout: o.Timeout, enabled: o.Enabled, gate: make(chan struct{}, 1)}, nil
}
func (c *Client) Close() error {
	if c != nil {
		c.closeOnce.Do(func() {
			c.closed.Store(true)
			if c.stream != nil {
				if c.stream.Close() != nil {
					c.closeErr = ErrTransport
				}
			}
		})
	}
	if c == nil {
		return nil
	}
	return c.closeErr
}
func (c *Client) enter(ctx context.Context) error {
	if c == nil {
		return ErrClosed
	}
	if !c.enabled {
		return ErrDisabled
	}
	if c.closed.Load() {
		return ErrClosed
	}
	select {
	case c.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if c.closed.Load() {
		<-c.gate
		return ErrClosed
	}
	if e := ctx.Err(); e != nil {
		<-c.gate
		return e
	}
	return nil
}
func (c *Client) leave() { <-c.gate }
func (c *Client) run(ctx context.Context, operation func() (json.RawMessage, error)) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	type result struct {
		raw json.RawMessage
		err error
	}
	done := make(chan result, 1)
	go func() { raw, e := operation(); done <- result{raw, e} }()
	select {
	case r := <-done:
		if r.err != nil {
			c.Close()
		}
		return r.raw, r.err
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}
func (c *Client) Initialize(ctx context.Context) error {
	if e := c.enter(ctx); e != nil {
		return e
	}
	defer c.leave()
	if c.initialized {
		return ErrState
	}
	_, e := c.run(ctx, func() (json.RawMessage, error) {
		raw, e := c.rpc("initialize", map[string]any{"clientInfo": map[string]any{"name": "openwises-managed-ide", "title": "OpenWises provider setup", "version": "1"}, "capabilities": map[string]any{"experimentalApi": true}})
		if e != nil {
			return nil, e
		}
		if e = c.send(map[string]any{"method": "initialized"}); e != nil {
			return nil, e
		}
		return raw, nil
	})
	if e == nil {
		c.initialized = true
	}
	return e
}

// Snapshot is immutable received DATA, not a native identity/ownership verdict.
// A retained snapshot may remain descriptive after it ceases to be writable.
type Snapshot struct {
	client     *Client
	generation uint64
	version    string
	raw        json.RawMessage
}

func (s Snapshot) Valid() bool                { return s.client != nil && s.generation != 0 }
func (s Snapshot) Version() (string, bool)    { return s.version, s.Valid() && s.version != "" }
func (s Snapshot) RawJSON() []byte            { return append([]byte(nil), s.raw...) }
func (Snapshot) String() string               { return "CodexConfigSnapshot(redacted)" }
func (s Snapshot) GoString() string           { return s.String() }
func (Snapshot) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexConfigSnapshot"}`), nil }
func validVersion(v string) bool {
	return v != "" && len(v) <= 512 && utf8.ValidString(v) && strings.IndexFunc(v, func(r rune) bool { return r < 32 }) < 0
}
func (c *Client) ReadConfig(ctx context.Context) (Snapshot, error) {
	if e := c.enter(ctx); e != nil {
		return Snapshot{}, e
	}
	defer c.leave()
	if !c.initialized {
		return Snapshot{}, ErrState
	}
	raw, e := c.run(ctx, func() (json.RawMessage, error) {
		return c.rpc("config/read", map[string]any{"includeLayers": true, "cwd": c.workspace})
	})
	if e != nil {
		return Snapshot{}, e
	}
	obj, e := object(raw)
	if e != nil {
		c.Close()
		return Snapshot{}, ErrProtocol
	}
	version := ""
	seen := false
	if layers, ok := obj["layers"]; ok && layers != nil {
		rows, ok := layers.([]any)
		if !ok {
			c.Close()
			return Snapshot{}, ErrProtocol
		}
		for _, row := range rows {
			layer, ok := row.(map[string]any)
			if !ok {
				c.Close()
				return Snapshot{}, ErrProtocol
			}
			name, ok := layer["name"].(map[string]any)
			if !ok {
				c.Close()
				return Snapshot{}, ErrProtocol
			}
			if name["type"] == "user" {
				if seen {
					c.Close()
					return Snapshot{}, ErrProtocol
				}
				seen = true
				v, ok := layer["version"].(string)
				if !ok || !validVersion(v) {
					c.Close()
					return Snapshot{}, ErrProtocol
				}
				version = v
			}
		}
	}
	c.generation++
	c.lastVersion = version
	c.used = false
	return Snapshot{c, c.generation, version, append([]byte(nil), raw...)}, nil
}

type Edit struct {
	KeyPath   string
	ValueJSON json.RawMessage
}

func (Edit) String() string               { return "CodexConfigEdit(redacted)" }
func (e Edit) GoString() string           { return e.String() }
func (Edit) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexConfigEdit"}`), nil }

// Response is a matching native RPC result, not filesystem readback or proof of
// inference, authentication, entitlement, current ownership or effective config.
type Response struct{ raw json.RawMessage }

func (r Response) RawJSON() []byte            { return append([]byte(nil), r.raw...) }
func (Response) String() string               { return "CodexConfigResponse(redacted)" }
func (r Response) GoString() string           { return r.String() }
func (Response) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexConfigResponse"}`), nil }
func (c *Client) BatchWrite(ctx context.Context, snapshot Snapshot, edits []Edit) (Response, error) {
	return c.batchWrite(ctx, snapshot, edits, true)
}

// ApplyWorkspaceDefaults accepts no key/value overrides. It only fills the
// fixed missing preferences observed in this client's user-layer snapshot.
func (c *Client) ApplyWorkspaceDefaults(ctx context.Context, snapshot Snapshot) (bool, error) {
	config, err := userLayerConfig(snapshot)
	if err != nil {
		return false, err
	}
	var edits []Edit
	for _, edit := range codexdefaults.Missing(config) {
		edits = append(edits, Edit{edit.KeyPath, json.RawMessage(edit.ValueJSON)})
	}
	_, err = c.batchWrite(ctx, snapshot, edits, false)
	return len(edits) > 0, err
}

// UserConfigJSON is descriptive native DATA, not an ownership or permission
// verdict. Callers still bind the actual process and private configuration.
func (s Snapshot) UserConfigJSON() ([]byte, error) {
	config, err := userLayerConfig(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(config)
}

// CheckWorkspaceDefaultsReadback verifies all user-layer values, including the
// unchanged provider, model and explicit user choices, after a fresh process.
func CheckWorkspaceDefaultsReadback(before, after Snapshot) error {
	previous, err := userLayerConfig(before)
	if err != nil {
		return err
	}
	current, err := userLayerConfig(after)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(codexdefaults.WithDefaults(previous), current) {
		return ErrProtocol
	}
	return nil
}

func userLayerConfig(snapshot Snapshot) (map[string]any, error) {
	if !snapshot.Valid() {
		return nil, ErrInput
	}
	obj, err := object(snapshot.raw)
	if err != nil {
		return nil, ErrInput
	}
	layers, valid := obj["layers"].([]any)
	if !valid {
		return nil, ErrInput
	}
	for _, row := range layers {
		layer, valid := row.(map[string]any)
		if !valid {
			return nil, ErrInput
		}
		name, valid := layer["name"].(map[string]any)
		if !valid || name["type"] != "user" {
			continue
		}
		config, valid := layer["config"].(map[string]any)
		if !valid {
			return nil, ErrInput
		}
		return config, nil
	}
	return nil, ErrInput
}

func (c *Client) batchWrite(ctx context.Context, snapshot Snapshot, edits []Edit, providerWrite bool) (Response, error) {
	if e := c.enter(ctx); e != nil {
		return Response{}, e
	}
	defer c.leave()
	if !c.initialized {
		return Response{}, ErrState
	}
	if snapshot.client != c || snapshot.generation != c.generation || c.used || snapshot.version != c.lastVersion || !validVersion(snapshot.version) {
		return Response{}, ErrVersion
	}
	if (providerWrite && (len(edits) < 3 || len(edits) > 7)) || (!providerWrite && len(edits) > 4) {
		return Response{}, ErrInput
	}
	seen := map[string]bool{}
	wire := make([]any, 0, len(edits))
	for _, edit := range edits {
		if seen[edit.KeyPath] {
			return Response{}, ErrInput
		}
		seen[edit.KeyPath] = true
		value, e := strictJSON(edit.ValueJSON)
		if e != nil {
			return Response{}, ErrInput
		}
		switch edit.KeyPath {
		case "model":
			if !providerWrite {
				return Response{}, ErrInput
			}
			if v, ok := value.(string); !ok || v == "" {
				return Response{}, ErrInput
			}
		case "model_provider":
			if !providerWrite {
				return Response{}, ErrInput
			}
			if value != ProviderID {
				return Response{}, ErrInput
			}
		case "model_providers." + ProviderID:
			if !providerWrite {
				return Response{}, ErrInput
			}
			if _, ok := value.(map[string]any); !ok {
				return Response{}, ErrInput
			}
		case "web_search", "approval_policy", "sandbox_mode", "sandbox_workspace_write.network_access":
			if !allowedDefaultEdit(snapshot, edit.KeyPath, value) {
				return Response{}, ErrInput
			}
		default:
			return Response{}, ErrInput
		}
		wire = append(wire, map[string]any{"keyPath": edit.KeyPath, "value": json.RawMessage(append([]byte(nil), edit.ValueJSON...)), "mergeStrategy": "replace"})
	}
	if providerWrite {
		for _, key := range []string{"model", "model_provider", "model_providers." + ProviderID} {
			if !seen[key] {
				return Response{}, ErrInput
			}
		}
	}
	if len(edits) == 0 {
		return Response{}, nil
	}
	// Consume before sending. Neither failure nor an unknown result can silently
	// reuse this version token or cause this client to replay a write.
	params := map[string]any{"edits": wire, "reloadUserConfig": false, "expectedVersion": snapshot.version}
	probe, e := json.Marshal(map[string]any{"id": c.nextID + 1, "method": "config/batchWrite", "params": params})
	if e != nil || len(probe) > MaxFrameBytes {
		return Response{}, ErrInput
	}
	c.used = true
	raw, e := c.run(ctx, func() (json.RawMessage, error) { return c.rpc("config/batchWrite", params) })
	if e != nil {
		if errors.Is(e, ErrRejected) {
			return Response{}, e
		}
		return Response{}, ErrOutcomeUnknown
	}
	return Response{append([]byte(nil), raw...)}, nil
}

// The runtime may request only these four product defaults. Independent of its
// file preflight, refuse any overwrite of the native read's explicit user-layer
// choice. The same value is safe for a fresh bootstrap; unknown layers are not.
func allowedDefaultEdit(snapshot Snapshot, key string, value any) bool {
	wanted := map[string]any{"web_search": "live", "approval_policy": "on-request", "sandbox_mode": "workspace-write", "sandbox_workspace_write.network_access": true}
	expected, known := wanted[key]
	if !known || !reflect.DeepEqual(value, expected) {
		return false
	}
	obj, err := object(snapshot.raw)
	if err != nil {
		return false
	}
	layers, valid := obj["layers"].([]any)
	if !valid {
		return false
	}
	for _, row := range layers {
		layer, valid := row.(map[string]any)
		if !valid {
			return false
		}
		name, valid := layer["name"].(map[string]any)
		if !valid || name["type"] != "user" {
			continue
		}
		config, valid := layer["config"].(map[string]any)
		if !valid {
			return false
		}
		if key == "sandbox_mode" || key == "sandbox_workspace_write.network_access" {
			if _, selected := config["default_permissions"]; selected {
				return false
			}
			if _, selected := config["permissions"]; selected {
				return false
			}
		}
		if key == "sandbox_workspace_write.network_access" {
			if mode, selected := config["sandbox_mode"]; selected && mode != "workspace-write" {
				return false
			}
			if table, selected := config["sandbox_workspace_write"]; selected {
				settings, valid := table.(map[string]any)
				if !valid {
					return false
				}
				if previous, selected := settings["network_access"]; selected {
					return reflect.DeepEqual(previous, value)
				}
			}
			return true
		}
		if previous, selected := config[key]; selected {
			return reflect.DeepEqual(previous, value)
		}
		return true
	}
	return false
}
func (c *Client) send(value any) error {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > MaxFrameBytes {
		return ErrInput
	}
	raw = append(raw, '\n')
	for len(raw) > 0 {
		n, e := c.stream.Write(raw)
		if e != nil || n <= 0 || n > len(raw) {
			return ErrTransport
		}
		raw = raw[n:]
	}
	return nil
}
func (c *Client) rpc(method string, params any) (json.RawMessage, error) {
	c.nextID++
	if c.nextID == 0 {
		return nil, ErrState
	}
	id := c.nextID
	if e := c.send(map[string]any{"id": id, "method": method, "params": params}); e != nil {
		return nil, e
	}
	for frames := 0; frames < 128; frames++ {
		raw, e := readFrame(c.reader)
		if e != nil {
			return nil, e
		}
		msg, e := object(raw)
		if e != nil {
			return nil, ErrProtocol
		}
		responseID, hasID := msg["id"]
		_, hasResult := msg["result"]
		_, hasError := msg["error"]
		if hasResult || hasError {
			n, ok := responseID.(json.Number)
			if !hasID || !ok || n.String() != strconv.FormatUint(id, 10) || hasResult == hasError {
				return nil, ErrProtocol
			}
			if hasError {
				if _, ok := msg["error"].(map[string]any); !ok {
					return nil, ErrProtocol
				}
				return nil, ErrRejected
			}
			if _, ok := msg["result"].(map[string]any); !ok {
				return nil, ErrProtocol
			}
			var envelope map[string]json.RawMessage
			if json.Unmarshal(raw, &envelope) != nil {
				return nil, ErrProtocol
			}
			return append(json.RawMessage(nil), envelope["result"]...), nil
		}
		if method, ok := msg["method"].(string); !ok || method == "" {
			return nil, ErrProtocol
		}
		if hasID {
			switch responseID.(type) {
			case nil, string, json.Number:
			default:
				return nil, ErrProtocol
			}
			if e := c.send(map[string]any{"id": responseID, "error": map[string]any{"code": -32601, "message": "Unsupported operation"}}); e != nil {
				return nil, e
			}
		}
	}
	return nil, ErrProtocol
}

// ReadAccount requests only current native account metadata. Refresh is always
// false: this API cannot login, refresh credentials or turn metadata into an
// ownership/model-entitlement verdict.
func (c *Client) ReadAccount(ctx context.Context) (Response, error) {
	if e := c.enter(ctx); e != nil {
		return Response{}, e
	}
	defer c.leave()
	if !c.initialized {
		return Response{}, ErrState
	}
	raw, e := c.run(ctx, func() (json.RawMessage, error) { return c.rpc("account/read", map[string]any{"refreshToken": false}) })
	if e != nil {
		return Response{}, e
	}
	return Response{append([]byte(nil), raw...)}, nil
}
