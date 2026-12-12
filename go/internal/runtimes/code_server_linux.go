//go:build linux

package runtimes

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const CodeServerConfigPath = ".config/code-server/config.yaml"

var ErrCodeServerConfigInput = errors.New("runtimes: invalid code-server configuration input")

// CodeServerConfigRequest is explicitly supplied managed-runtime data, not
// account/password policy or permission to configure another user's home.
type CodeServerConfigRequest struct {
	Root               string
	OwnerUID, OwnerGID int
	Bind               string
	Port               int
	Password           string `json:"-"`
}

func (CodeServerConfigRequest) String() string     { return "CodeServerConfigRequest(redacted)" }
func (r CodeServerConfigRequest) GoString() string { return r.String() }

// CodeServerConfigText is the managed config.yaml without its final newline.
func CodeServerConfigText(bind string, port int) string {
	return fmt.Sprintf("bind-addr: %s:%d\nauth: none\ncert: false\ndisable-telemetry: true\ndisable-update-check: true\nenable-remote-storage: true\napp-name: OpenWises", bind, port)
}

// ApplyCodeServerConfig rewrites only the fixed managed YAML target, just
// like ide._config_content/_reset. Existing YAML is not interpreted as JSON
// or merged. The shared scoped writer retains owner/private/link guards,
// atomic replacement and honest Changed metadata on post-rename errors.
// It does not change a database/password hash or restart/run any service.
func ApplyCodeServerConfig(req CodeServerConfigRequest) (SettingsWrite, error) {
	if !validSettingsPath(req.Root, CodeServerConfigPath) || req.OwnerUID < 0 || req.OwnerGID < 0 {
		return SettingsWrite{}, ErrSettingsPath
	}
	addr, err := netip.ParseAddr(req.Bind)
	if err != nil || addr.Zone() != "" || req.Port < 1 || req.Port > 65535 || !utf8.ValidString(req.Password) || strings.ContainsAny(req.Password, "\x00\r\n") {
		return SettingsWrite{}, ErrCodeServerConfigInput
	}
	// applySettingsJSON supplies the one final newline for this exact template.
	// auth: none (2026-11-11): code-server listens on loopback only and is
	// reached through the moderation proxy, which requires the node portal
	// sign-in (internal/idesso). There is no IDE password page any more;
	// Password is still validated for callers but never written.
	content := []byte(CodeServerConfigText(req.Bind, req.Port))
	if len(content)+1 > MaxSettingsBytes {
		return SettingsWrite{}, ErrSettingsSize
	}
	return applySettingsJSON(ClaudeSettingsRequest{Root: req.Root, RelativePath: CodeServerConfigPath, OwnerUID: req.OwnerUID, OwnerGID: req.OwnerGID}, func(_ []byte) ([]byte, error) { return content, nil })
}
