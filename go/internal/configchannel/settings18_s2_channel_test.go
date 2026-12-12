package configchannel_test

// Issue #18 S2: the auth.save typed validation code on the wire. The
// server publishes exactly {"ok":false,"error":"auth_settings_invalid",
// "code":<known>} for auth.save only; the client rebuilds a local
// carrier only for that exact shape on the operation it sent, and
// treats every other failure shape as the generic unavailable error.
// All values are synthetic fixtures.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/portal"
)

const s2Marker = "s2-wire-marker-fixture"

func s2ShortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// s2Raw sends one request over the socket and returns the raw reply map.
func s2Raw(t *testing.T, path string, req map[string]any) map[string]any {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := json.Marshal(req)
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(line, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func s2Form() map[string]any {
	return map[string]any{
		"mail_provider": "resend", "mail_from": "ops@example.invalid",
		"mail_api_key": "rk-s2-fixture",
	}
}

func TestS2AuthSaveWireExactShape(t *testing.T) {
	f := newFixture(t)
	f.dir = s2ShortDir(t)
	_, path := f.serve(t, "c", f.uid)
	bad := s2Form()
	bad["smtp_port"] = "abc"
	got := s2Raw(t, path, map[string]any{"operation": "auth.save", "actor": "u_root", "payload": bad})
	if len(got) != 3 || got["ok"] != false || got["error"] != "auth_settings_invalid" || got["code"] != "smtp_port_invalid" {
		t.Fatalf("wire: %v", got)
	}
	tr := configchannel.NewUnixTransport(path, f.uid)
	_, err := tr.Request(context.Background(), "auth.save", bad, "u_root")
	c, ok := adminpages.AuthSettingsValidation(err)
	if code, _ := c.Code(); !ok || code != adminpages.AuthSettingsSMTPPortInvalid {
		t.Fatalf("client carrier: %v", err)
	}
	var rt *adminpages.RuntimeError
	if errors.As(err, &rt) || errors.Is(err, adminpages.ErrValue) {
		t.Fatal("carrier must not also be runtime/ErrValue")
	}
	// Valid save: strict saved:true unchanged.
	res, err := tr.Request(context.Background(), "auth.save", s2Form(), "u_root")
	if err != nil || len(res) != 1 || res["saved"] != true {
		t.Fatalf("valid save: %v %v", res, err)
	}
	// Shape/field/type failures before SaveSettingsAs stay bare.
	for _, req := range []map[string]any{
		{"operation": "auth.save", "actor": "u_root", "payload": map[string]any{"smtp_port": "abc", "nope": "x"}},
		{"operation": "auth.save", "actor": "u_root", "payload": map[string]any{"smtp_port": 5}},
		{"operation": "auth.save", "actor": "", "payload": bad},
		{"operation": "auth.save", "actor": "u_root", "payload": bad, "extra": 1},
	} {
		if got := s2Raw(t, path, req); len(got) != 1 || got["ok"] != false {
			t.Fatalf("pre-check failure exposed: %v", got)
		}
	}
	// Source corruption: bare ok:false, client unavailable, no code.
	if _, err := f.a.DB().Exec(`UPDATE settings SET value=? WHERE name='auth'`, s2Marker); err != nil {
		t.Fatal(err)
	}
	if got := s2Raw(t, path, map[string]any{"operation": "auth.save", "actor": "u_root", "payload": bad}); len(got) != 1 || got["ok"] != false {
		t.Fatalf("source error exposed: %v", got)
	}
	_, err = tr.Request(context.Background(), "auth.save", bad, "u_root")
	if !errors.As(err, &rt) || strings.Contains(err.Error(), s2Marker) {
		t.Fatalf("source error must be unavailable: %v", err)
	}
	if _, ok := adminpages.AuthSettingsValidation(err); ok {
		t.Fatal("source error rebuilt as carrier")
	}
}

func TestS2DirectDispatchKeepsErrValueChain(t *testing.T) {
	f := newFixture(t)
	bad := s2Form()
	bad["smtp_security"] = "none"
	_, err := configchannel.Dispatch(context.Background(), f.a, f.business, f.port,
		map[string]any{"operation": "auth.save", "actor": "u_root", "payload": bad})
	if !errors.Is(err, portal.ErrValue) {
		t.Fatalf("direct Dispatch lost ErrValue: %v", err)
	}
	if c, ok := adminpages.AuthSettingsValidation(err); !ok {
		t.Fatal("direct Dispatch lost carrier")
	} else if code, _ := c.Code(); code != adminpages.AuthSettingsSMTPTLSRequired {
		t.Fatalf("code %v", code)
	}
	if strings.Contains(err.Error(), "none") {
		t.Fatal("error echoes input")
	}
}

// s2Operator returns a known carrier from an operator op: never public.
type s2Operator struct {
	accounts configchannel.DispatchAccounts
}

func (o s2Operator) ServesAccounts(a configchannel.DispatchAccounts) bool { return a == o.accounts }
func (o s2Operator) OperatorReadPublic(context.Context) (map[string]any, error) {
	return nil, adminpages.NewAuthSettingsValidationError(adminpages.AuthSettingsMailFromInvalid)
}
func (o s2Operator) OperatorDisableCollection(context.Context, string, string) (map[string]any, error) {
	return nil, adminpages.NewAuthSettingsValidationError(adminpages.AuthSettingsMailFromInvalid)
}

func TestS2OtherOpsNeverExposeCarrier(t *testing.T) {
	f := newFixture(t)
	dir := s2ShortDir(t)
	path := filepath.Join(dir, "o")
	srv, err := configchannel.NewServerWithOperator(path, f.a, f.business, f.port, f.uid, s2Operator{f.a})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { _ = srv.Close() })
	got := s2Raw(t, path, map[string]any{"operation": "operator.read_public", "actor": "u_root", "payload": map[string]any{}})
	if len(got) != 1 || got["ok"] != false {
		t.Fatalf("operator carrier exposed: %v", got)
	}
}

// s2FakeServer answers every connection with one fixed raw line.
func s2FakeServer(t *testing.T, line string) string {
	t.Helper()
	path := filepath.Join(s2ShortDir(t), "f")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadBytes('\n')
				_, _ = conn.Write([]byte(line + "\n"))
			}()
		}
	}()
	return path
}

func TestS2ClientMaliciousWireRefused(t *testing.T) {
	valid := `{"ok":false,"error":"auth_settings_invalid","code":"smtp_port_invalid"}`
	cases := []struct{ name, op, line string }{
		{"unknown_code", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":"` + s2Marker + `"}`},
		{"empty_code", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":""}`},
		{"case_variant", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":"SMTP_PORT_INVALID"}`},
		{"error_case_variant", "auth.save", `{"ok":false,"error":"Auth_Settings_Invalid","code":"smtp_port_invalid"}`},
		{"code_number", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":5}`},
		{"code_null", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":null}`},
		{"code_object", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":{"x":1}}`},
		{"extra_message", "auth.save", `{"ok":false,"error":"auth_settings_invalid","code":"smtp_port_invalid","message":"` + s2Marker + `"}`},
		{"missing_error", "auth.save", `{"ok":false,"code":"smtp_port_invalid"}`},
		{"missing_code", "auth.save", `{"ok":false,"error":"auth_settings_invalid"}`},
		{"ok_string", "auth.save", `{"ok":"false","error":"auth_settings_invalid","code":"smtp_port_invalid"}`},
		{"ok_true_error", "auth.save", `{"ok":true,"error":"auth_settings_invalid","code":"smtp_port_invalid"}`},
		{"ok_false_result", "auth.save", `{"ok":false,"result":{"saved":true},"code":"smtp_port_invalid"}`},
		{"ok_true_result_code", "auth.save", `{"ok":true,"result":{"saved":true},"code":"smtp_port_invalid"}`},
		{"error_message_marker", "auth.save", `{"ok":false,"error":"` + s2Marker + `"}`},
		{"cross_read_public", "auth.read_public", valid},
		{"cross_directory", "directory.save", valid},
		{"cross_operator", "operator.read_public", valid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := s2FakeServer(t, tc.line)
			tr := configchannel.NewUnixTransport(path, os.Getuid())
			res, err := tr.Request(context.Background(), tc.op, map[string]any{}, "u_root")
			if err == nil || res != nil {
				t.Fatalf("malicious reply accepted: %v", res)
			}
			var rt *adminpages.RuntimeError
			if !errors.As(err, &rt) {
				t.Fatalf("not unavailable: %T %v", err, err)
			}
			var c *adminpages.AuthSettingsValidationError
			if errors.As(err, &c) {
				t.Fatal("carrier rebuilt")
			}
			var dc *adminpages.DirectoryConflict
			if errors.As(err, &dc) || errors.Is(err, adminpages.ErrValue) || errors.Is(err, adminpages.ErrPermission) {
				t.Fatal("reclassified as input/permission")
			}
			if strings.Contains(err.Error(), s2Marker) || strings.Contains(err.Error(), "smtp_port") {
				t.Fatalf("client echoes wire text: %v", err)
			}
		})
	}
	// Control: the exact valid shape on auth.save is accepted, and the
	// old directory_changed two-key shape still yields the conflict.
	tr := configchannel.NewUnixTransport(s2FakeServer(t, valid), os.Getuid())
	if _, err := tr.Request(context.Background(), "auth.save", map[string]any{}, "u_root"); err == nil {
		t.Fatal("valid control")
	} else if _, ok := adminpages.AuthSettingsValidation(err); !ok {
		t.Fatalf("valid control not rebuilt: %v", err)
	}
	tr = configchannel.NewUnixTransport(s2FakeServer(t, `{"ok":false,"error":"directory_changed"}`), os.Getuid())
	_, err := tr.Request(context.Background(), "directory.save", map[string]any{}, "u_root")
	var dc *adminpages.DirectoryConflict
	if !errors.As(err, &dc) {
		t.Fatalf("directory conflict changed: %v", err)
	}
	tr = configchannel.NewUnixTransport(s2FakeServer(t, `{"ok":true,"result":{"saved":true}}`), os.Getuid())
	if res, err := tr.Request(context.Background(), "auth.save", map[string]any{}, "u_root"); err != nil || res["saved"] != true {
		t.Fatalf("saved shape changed: %v %v", res, err)
	}
	// Unexpected service identity keeps the old ErrPermission refusal
	// before anything is sent.
	tr = configchannel.NewUnixTransport(s2FakeServer(t, valid), os.Getuid()+1)
	if _, err := tr.Request(context.Background(), "auth.save", map[string]any{}, "u_root"); !errors.Is(err, adminpages.ErrPermission) {
		t.Fatalf("identity mismatch classification changed: %v", err)
	}
}
