package ideextensions

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrInstallationUnavailable is the source's "Codex package metadata is
// unavailable." It never carries a path, raw JSON or command output.
var ErrInstallationUnavailable = errors.New("Codex package metadata is unavailable.")

const maxRegistryBytes = 8 * 1024 * 1024

// CodexInstallation is the installed openai.chatgpt metadata the source
// helper reports: Version nil means missing/null (a pointer to "" is an
// explicit empty string); Pinned is true only for JSON true. It is DATA for
// the unchanged PlanExtensionInstall; it never sets artifactVerified.
type CodexInstallation struct {
	Version *string
	Pinned  bool
}

// ReadCodexInstallation is the Go port of the _codex_installation inner
// helper for the CURRENT euid's already established private HOME. It never
// switches user, runs sudo/code-server or writes anything. A missing registry
// is {nil,false} with no error; every other failure is ErrInstallationUnavailable.
func ReadCodexInstallation(home string) (CodexInstallation, error) {
	if !filepath.IsAbs(home) {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	path := pathlibNormalize(home + "/.local/share/code-server/extensions/extensions.json")
	if realpathNonStrict(path, 0) != path {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return CodexInstallation{}, nil // source FileNotFoundError: no registry
	}
	if err != nil {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return CodexInstallation{}, ErrInstallationUnavailable // declared delta: non-regular refused
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || uint32(st.Mode)&0o022 != 0 || st.Nlink != 1 || st.Size > maxRegistryBytes {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	// the path must still name the opened file (narrows, does not remove, a swap race)
	if again, err := os.Lstat(path); err != nil || !os.SameFile(again, fi) {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if err != nil || len(raw) > maxRegistryBytes {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	text := string(raw)
	// Q41.b.R3: the bounded per-token digit guard runs BEFORE the parser, so
	// no over-limit integer is ever converted to arbitrary precision. On
	// malformed text the scanner only reads within bounds; parsing then fails.
	if intTokenTooLong(text) {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	rows, err := pyLoadsText(text)
	if err != nil {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	return evaluateRegistry(rows)
}

// pythonMaxIntDigits is CPython's default int_max_str_digits. json.loads
// converts every JSON integer token while scanning, so a token with more
// decimal digits (sign excluded) fails even in an unused field or a value a
// later duplicate key overwrites (Q41.b.R1/R2). Strings and float/exponent
// tokens are unaffected.
const pythonMaxIntDigits = 4300

// intTokenTooLong scans already-validated JSON text token by token: string
// literals (with escapes) are skipped; each number token without '.', 'e' or
// 'E' is an integer token whose digit count is checked.
func intTokenTooLong(text string) bool {
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '"':
			i++
			for i < len(text) && text[i] != '"' {
				if text[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '-' || (c >= '0' && c <= '9'):
			j := i
			isInt := true
			digits := 0
			for j < len(text) && strings.IndexByte("+-0123456789.eE", text[j]) >= 0 {
				switch d := text[j]; {
				case d == '.' || d == 'e' || d == 'E':
					isInt = false
				case d >= '0' && d <= '9':
					digits++
				}
				j++
			}
			if isInt && digits > pythonMaxIntDigits {
				return true
			}
			i = j
		default:
			i++
		}
	}
	return false
}

// evaluateRegistry mirrors the source comprehension over json.loads output:
// every row is evaluated (no short-circuit), more than one match fails.
func evaluateRegistry(rows *pyValue) (CodexInstallation, error) {
	var items []*pyValue
	switch {
	case rows.kind == pyList:
		items = rows.list
	case rows.kind == pyDict && len(rows.pairs) == 0, rows.kind == pyStr && len(rows.s) == 0:
		items = nil // iterating an empty dict/str yields nothing in the source
	default:
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	var match *pyValue
	matches := 0
	for _, r := range items {
		if r.kind != pyDict {
			return CodexInstallation{}, ErrInstallationUnavailable
		}
		ident, ok := r.get("identifier")
		if !ok {
			ident = &pyValue{kind: pyDict}
		}
		if ident.kind != pyDict {
			return CodexInstallation{}, ErrInstallationUnavailable
		}
		id, ok := ident.get("id")
		if !ok {
			id = pyString("")
		}
		if id.kind != pyStr {
			return CodexInstallation{}, ErrInstallationUnavailable
		}
		if runesEqual(pyLower(id.s), "openai.chatgpt") {
			matches++
			match = r
		}
	}
	if matches > 1 {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	if match == nil {
		return CodexInstallation{}, nil
	}
	var out CodexInstallation
	if v, ok := match.get("version"); ok && v.kind != pyNull {
		if v.kind != pyStr {
			return CodexInstallation{}, ErrInstallationUnavailable // declared typed delta
		}
		for _, r := range v.s {
			if r >= 0xD800 && r <= 0xDFFF {
				// Q41.b.R1: a lone surrogate cannot be represented in a Go
				// string without loss; never return an altered version.
				return CodexInstallation{}, ErrInstallationUnavailable
			}
		}
		s := string(v.s)
		out.Version = &s
	}
	meta, ok := match.get("metadata")
	if !ok {
		meta = &pyValue{kind: pyDict}
	}
	if meta.kind != pyDict {
		return CodexInstallation{}, ErrInstallationUnavailable
	}
	if p, ok := meta.get("pinned"); ok && p.kind == pyBool && p.b {
		out.Pinned = true
	}
	return out, nil
}
