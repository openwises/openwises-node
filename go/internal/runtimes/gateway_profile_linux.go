//go:build linux

package runtimes

import (
	"bytes"
	"errors"
	"net/url"
	"os"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// Existing shell markers/provider variable names are compatibility protocols.
// Preserve them so old managed blocks are replaced, not duplicated.
const (
	GatewayProfilePath        = ".profile"
	LegacyGatewayBlockPrefix  = "# --- gateway platform"
	LegacyGatewayBlockStart   = "# --- gateway platform: access config (managed, do not edit) ---"
	LegacyGatewayBlockEnd     = "# --- end gateway platform ---"
	LegacyAnthropicBaseURLEnv = "ANTHROPIC_BASE_URL"
	LegacyAnthropicAPIKeyEnv  = "ANTHROPIC_API_KEY"
	LegacyOpenAIBaseURLEnv    = "OPENAI_BASE_URL"
	LegacyOpenAIAPIKeyEnv     = "OPENAI_API_KEY"
)

var (
	ErrGatewayProfileInput = errors.New("runtimes: explicit private gateway profile inputs required")
	ErrGatewayProfileBlock = errors.New("runtimes: ambiguous managed gateway profile block")
)

// GatewayProfileRequest is existing trusted server account/configuration data,
// not an ownership/entitlement grant. Home must already be owned and private.
// No account/home discovery, decrypt, key generation, shell execution or sudo.
type GatewayProfileRequest struct {
	Home               string
	OwnerUID, OwnerGID int
	BaseURL            string
	OwnKey             string `json:"-"`
}

func (GatewayProfileRequest) String() string     { return "GatewayProfileRequest(redacted)" }
func (r GatewayProfileRequest) GoString() string { return r.String() }
func (GatewayProfileRequest) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"GatewayProfileRequest"}`), nil
}

// gatewayProfileQuote mirrors Python shlex.quote's ASCII safe alphabet. The
// existing extension helper is private to its package; no accepted helper is
// exported/changed just to share this small protocol operation.
func gatewayProfileQuote(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
		}
	}
	return s
}
func gatewayProfileInput(req GatewayProfileRequest) (string, error) {
	if !validSettingsPath(req.Home, GatewayProfilePath) || req.Home == "/" || req.OwnerUID <= 0 || req.OwnerGID < 0 || !utf8.ValidString(req.OwnKey) || len(req.OwnKey) == 0 || len(req.OwnKey) > 4096 || strings.TrimSpace(req.OwnKey) == "" || strings.ContainsAny(req.OwnKey, "\x00\r\n") || !utf8.ValidString(req.BaseURL) || strings.IndexFunc(req.BaseURL, unicode.IsControl) >= 0 {
		return "", ErrGatewayProfileInput
	}
	u, e := url.Parse(req.BaseURL)
	if e != nil || u.Host == "" || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", ErrGatewayProfileInput
	}
	return strings.TrimRight(req.BaseURL, "/"), nil
}

// Anchor from / with no symlink component. Root/target-owned, non-writable
// ancestors and exact targetHome0700 mirror the managed Linux storage policy.
func gatewayProfileHome(home string, uid, gid int) (*os.Root, error) {
	if uid <= 0 || gid < 0 || !validSettingsPath(home, GatewayProfilePath) || home == "/" {
		return nil, ErrGatewayProfileInput
	}
	current, e := os.OpenRoot("/")
	if e != nil {
		return nil, ErrSettingsOwnership
	}
	parts := strings.Split(strings.TrimPrefix(home, "/"), "/")
	for n, part := range parts {
		info, e := current.Lstat(part)
		if e != nil {
			current.Close()
			return nil, ErrSettingsOwnership
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || (int(st.Uid) != 0 && int(st.Uid) != uid) {
			current.Close()
			return nil, ErrSettingsOwnership
		}
		next, e := current.OpenRoot(part)
		current.Close()
		if e != nil {
			return nil, ErrSettingsOwnership
		}
		current = next
		j, e := current.Stat(".")
		if e != nil || !os.SameFile(info, j) {
			current.Close()
			return nil, ErrSettingsOwnership
		}
		if n == len(parts)-1 && (!private(j, uid, gid, true) || j.Mode().Perm() != 0700) {
			current.Close()
			return nil, ErrSettingsOwnership
		}
	}
	return current, nil
}
func gatewayProfileRead(home string, uid, gid int) ([]byte, bool, error) {
	r, e := gatewayProfileHome(home, uid, gid)
	if e != nil {
		return nil, false, e
	}
	defer r.Close()
	return readSettings(r, GatewayProfilePath, uid, gid)
}

// stripGatewayProfile preserves all unmanaged bytes. Complete managed blocks
// at byte0/EOF and adjacent blocks are handled as well as normal source blocks;
// nested/orphan markers refuse unchanged rather than deleting ambiguous text.
func stripGatewayProfile(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, ErrGatewayProfileBlock
	}
	var out strings.Builder
	inside := false
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		marker := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if strings.HasPrefix(marker, LegacyGatewayBlockPrefix) {
			if inside {
				return nil, ErrGatewayProfileBlock
			}
			inside = true
			continue
		}
		if strings.HasPrefix(marker, LegacyGatewayBlockEnd) {
			if !inside || marker != LegacyGatewayBlockEnd {
				return nil, ErrGatewayProfileBlock
			}
			inside = false
			continue
		}
		if !inside {
			out.WriteString(line)
		}
	}
	if inside {
		return nil, ErrGatewayProfileBlock
	}
	return []byte(out.String()), nil
}
func mergedGatewayProfile(raw []byte, base, key string) ([]byte, error) {
	other, e := stripGatewayProfile(raw)
	if e != nil {
		return nil, e
	}
	// Source rstrip('\n') + '\n' + leading-newline block. The brand comment
	// is the sole new output line; legacy block and env identifiers stay exact.
	block := strings.Join([]string{"", LegacyGatewayBlockStart, "# OpenWises managed gateway environment.", "export " + LegacyAnthropicBaseURLEnv + "=" + gatewayProfileQuote(base), "export " + LegacyAnthropicAPIKeyEnv + "=" + gatewayProfileQuote(key), "export " + LegacyOpenAIBaseURLEnv + "=" + gatewayProfileQuote(base+"/v1"), "export " + LegacyOpenAIAPIKeyEnv + "=" + gatewayProfileQuote(key), LegacyGatewayBlockEnd}, "\n")
	return []byte(strings.TrimRight(string(other), "\n") + "\n" + block), nil // accepted writer adds final LF
}

// PreflightGatewayProfile is read-only and takes no credential; existing
// server assembly can use it before decrypt. It creates no lock or directory.
func PreflightGatewayProfile(home string, uid, gid int) error {
	raw, _, e := gatewayProfileRead(home, uid, gid)
	if e != nil {
		return e
	}
	_, e = stripGatewayProfile(raw)
	return e
}

// ApplyGatewayProfile updates only fixed.profile via the accepted private
// atomic/CAS writer. It rechecks exact fresh bytes under that writer's shared
// lock. Status is configured_only, not a native/permission/entitlement proof.
func ApplyGatewayProfile(req GatewayProfileRequest) (SettingsWrite, error) {
	base, e := gatewayProfileInput(req)
	if e != nil {
		return SettingsWrite{}, e
	}
	before, exists, e := gatewayProfileRead(req.Home, req.OwnerUID, req.OwnerGID)
	if e != nil {
		return SettingsWrite{}, e
	}
	if _, e = mergedGatewayProfile(before, base, req.OwnKey); e != nil {
		return SettingsWrite{}, e
	}
	return applySettingsJSON(ClaudeSettingsRequest{Root: req.Home, RelativePath: GatewayProfilePath, OwnerUID: req.OwnerUID, OwnerGID: req.OwnerGID}, func(existing []byte) ([]byte, error) {
		fresh, present, e := gatewayProfileRead(req.Home, req.OwnerUID, req.OwnerGID)
		if e != nil {
			return nil, e
		}
		if present != exists || !bytes.Equal(fresh, before) || (present && !bytes.Equal(existing, fresh)) {
			return nil, ErrSettingsConflict
		}
		return mergedGatewayProfile(fresh, base, req.OwnKey)
	})
}
