package ideextensions

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

const installmetaFixtureSHA = "022c8ad91aa3f91d386e4eb36fcabf0180ee20aebbb1447c1969a3f68a7313f4"

type installCase struct {
	Name        string   `json:"name"`
	OK          bool     `json:"ok"`
	Version     any      `json:"version"`
	VersionType string   `json:"version_type"`
	Pinned      bool     `json:"pinned"`
	Spec        caseSpec `json:"spec"`
}

type caseSpec struct {
	Absent           string `json:"absent"`
	ContentB64       string `json:"content_b64"`
	ContentGenerated string `json:"content_generated"`
	ContentSHA256    string `json:"content_sha256"`
	Mode             int    `json:"mode"`
	Link             string `json:"link"`
}

func loadInstallCases(t *testing.T) []installCase {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "ideextensions-installmeta", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != installmetaFixtureSHA {
		t.Fatal("source oracle fixture bytes changed")
	}
	var d struct {
		Cases []installCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Cases) != 43 {
		t.Fatalf("oracle cases = %d, want 43", len(d.Cases))
	}
	return d.Cases
}

func specContent(t *testing.T, s caseSpec) ([]byte, bool) {
	t.Helper()
	switch {
	case s.ContentB64 != "":
		b, err := base64.StdEncoding.DecodeString(s.ContentB64)
		if err != nil {
			t.Fatal(err)
		}
		return b, true
	case s.ContentGenerated != "":
		n, err := strconv.Atoi(s.ContentGenerated[strings.LastIndexByte(s.ContentGenerated, ':')+1:])
		if err != nil {
			t.Fatal(err)
		}
		b := append(append([]byte("["), bytes.Repeat([]byte(" "), n-2)...), ']')
		return b, true
	case s.ContentSHA256 != "":
		return []byte{}, true // empty content
	}
	return nil, false
}

// buildHome recreates the oracle's file layout for one case spec.
func buildHome(t *testing.T, s caseSpec) string {
	t.Helper()
	home := t.TempDir()
	ext := filepath.Join(home, ".local/share/code-server/extensions")
	path := filepath.Join(ext, "extensions.json")
	if s.Absent != "dirs" {
		if s.Link == "symlink_parent" {
			if err := os.MkdirAll(filepath.Join(home, "real-ext"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(ext), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, "real-ext"), ext); err != nil {
				t.Fatal(err)
			}
		} else if err := os.MkdirAll(ext, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if content, ok := specContent(t, s); ok {
		if h := sha256.Sum256(content); s.ContentSHA256 != "" && hex.EncodeToString(h[:]) != s.ContentSHA256 {
			t.Fatal("rebuilt content differs from the oracle's")
		}
		target := path
		if s.Link == "symlink_leaf" {
			target = filepath.Join(home, "elsewhere.json")
		}
		if err := os.WriteFile(target, content, 0o600); err != nil {
			t.Fatal(err)
		}
		mode := s.Mode
		if mode == 0 {
			mode = 0o644
		}
		if err := os.Chmod(target, os.FileMode(mode)); err != nil {
			t.Fatal(err)
		}
		if s.Link == "symlink_leaf" {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}
		if s.Link == "hardlink" {
			if err := os.Link(path, filepath.Join(home, "second-link.json")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s.Link == "directory" {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestReadCodexInstallationMatchesSourceOracle(t *testing.T) {
	identical, deltas := 0, 0
	for _, c := range loadInstallCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			got, err := ReadCodexInstallation(buildHome(t, c.Spec))
			if c.Name == "version_number" {
				// declared fail-closed delta: the typed planner cannot take a number
				if !c.OK || c.VersionType != "int" || !errors.Is(err, ErrInstallationUnavailable) {
					t.Fatalf("declared delta: source ok=%v type=%s, go err=%v", c.OK, c.VersionType, err)
				}
				deltas++
				return
			}
			if !c.OK {
				if !errors.Is(err, ErrInstallationUnavailable) {
					t.Fatalf("source refused, go = %+v %v", got, err)
				}
				identical++
				return
			}
			if err != nil {
				t.Fatalf("source ok, go err %v", err)
			}
			switch c.Version.(type) {
			case nil:
				if got.Version != nil {
					t.Fatalf("version %q, source null", *got.Version)
				}
			case string:
				if got.Version == nil || *got.Version != c.Version.(string) {
					t.Fatalf("version %v, source %q", got.Version, c.Version)
				}
			}
			if got.Pinned != c.Pinned {
				t.Fatalf("pinned %v, source %v", got.Pinned, c.Pinned)
			}
			identical++
		})
	}
	t.Logf("identical=%d declared_delta=%d", identical, deltas)
	if identical != 42 || deltas != 1 {
		t.Fatalf("identical=%d delta=%d, want 42/1", identical, deltas)
	}
}

func TestReadCodexInstallationExtraGuards(t *testing.T) {
	t.Run("fifo_refused_without_blocking", func(t *testing.T) {
		home := t.TempDir()
		ext := filepath.Join(home, ".local/share/code-server/extensions")
		if err := os.MkdirAll(ext, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(ext, "extensions.json"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := ReadCodexInstallation(home); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrInstallationUnavailable) {
				t.Fatalf("fifo = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reader blocked on a FIFO")
		}
	})
	t.Run("neutral_error_and_read_only", func(t *testing.T) {
		secret := "SECRET-CONTENT-MARKER"
		home := buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(`[{"identifier":{"id":"openai.chatgpt"},"version":"1","metadata":"` + secret + `"}]`))})
		path := filepath.Join(home, ".local/share/code-server/extensions/extensions.json")
		before, _ := os.Stat(path)
		data, _ := legacybrand.ReadFixture(path)
		_, err := ReadCodexInstallation(home)
		if !errors.Is(err, ErrInstallationUnavailable) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), home) {
			t.Fatalf("error not neutral: %v", err)
		}
		after, _ := os.Stat(path)
		data2, _ := legacybrand.ReadFixture(path)
		entries, _ := os.ReadDir(filepath.Dir(path))
		if !bytes.Equal(data, data2) || !before.ModTime().Equal(after.ModTime()) || len(entries) != 1 {
			t.Fatal("reader changed the registry directory")
		}
	})
	t.Run("relative_home", func(t *testing.T) {
		if _, err := ReadCodexInstallation("relative/home"); !errors.Is(err, ErrInstallationUnavailable) {
			t.Fatal(err)
		}
	})
}

func TestInstallationThroughUnchangedPlanner(t *testing.T) {
	pinned := buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(`[{"identifier":{"id":"openai.chatgpt"},"version":"26.1007.21434","metadata":{"pinned":true}}]`))})
	got, err := ReadCodexInstallation(pinned)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := PlanExtensionInstall(got.Version, got.Pinned, false); err != nil || p.Action != "preserve" {
		t.Fatalf("pinned install = %+v %v, want preserve", p, err)
	}
	absent, err := ReadCodexInstallation(t.TempDir())
	if err != nil || absent.Version != nil || absent.Pinned {
		t.Fatalf("absent registry = %+v %v", absent, err)
	}
	if p, err := PlanExtensionInstall(absent.Version, absent.Pinned, false); err != nil || p.Action != "blocked" {
		t.Fatalf("absent = %+v %v, want blocked (artifactVerified never set by reading)", p, err)
	}
	unpinned := buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(`[{"identifier":{"id":"openai.chatgpt"},"version":"1.2"}]`))})
	u, err := ReadCodexInstallation(unpinned)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := PlanExtensionInstall(u.Version, u.Pinned, false); err != nil || p.Action != "blocked" {
		t.Fatalf("unpinned = %+v %v, want blocked", p, err)
	}
}

// Q41.b.R1 regressions (Root 08:58 HOLD): Python 3.13.5 int_max_str_digits
// (4300, sign excluded) and lossless version representation.
func TestR1IntegerDigitLimitAndLoneSurrogate(t *testing.T) {
	reg := func(t *testing.T, body string) string {
		return buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(body))})
	}
	match := `{"identifier":{"id":"openai.chatgpt"},"version":"1.2","metadata":{"pinned":true}}`
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{
		"int_4300_unused":     {`[` + match + `,{"x":` + strings.Repeat("1", 4300) + `}]`, true},
		"int_minus_4300":      {`[` + match + `,{"x":-` + strings.Repeat("1", 4300) + `}]`, true},
		"int_4301_unused":     {`[` + match + `,{"x":` + strings.Repeat("1", 4301) + `}]`, false},
		"int_minus_4301":      {`[` + match + `,{"x":-` + strings.Repeat("1", 4301) + `}]`, false},
		"float_long_mantissa": {`[` + match + `,{"x":` + strings.Repeat("1", 5000) + `.5}]`, true},
		"exponent_huge":       {`[` + match + `,{"x":1e99999}]`, true},
	} {
		got, err := ReadCodexInstallation(reg(t, c.body))
		if c.ok != (err == nil) {
			t.Errorf("%s: err=%v, python ok=%v", name, err, c.ok)
		}
		if c.ok && (got.Version == nil || *got.Version != "1.2" || !got.Pinned) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	lone := reg(t, `[{"identifier":{"id":"openai.chatgpt"},"version":"1.\ud800","metadata":{"pinned":true}}]`)
	if got, err := ReadCodexInstallation(lone); !errors.Is(err, ErrInstallationUnavailable) {
		t.Fatalf("lone surrogate version = %+v %v, want Unavailable", got, err)
	}
	for name, c := range map[string]struct{ body, want string }{
		"paired_escape": {`[{"identifier":{"id":"openai.chatgpt"},"version":"1.\ud83d\ude00"}]`, "1.\U0001F600"},
		"real_fffd":     {`[{"identifier":{"id":"openai.chatgpt"},"version":"1.\ufffd"}]`, "1.\uFFFD"},
	} {
		got, err := ReadCodexInstallation(reg(t, c.body))
		if err != nil || got.Version == nil || *got.Version != c.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// Q41.b.R2 author control (Root 09:00): Python checks the digit limit per
// integer TOKEN, so an over-limit integer later overwritten by a duplicate key
// still fails; an over-limit string or exponent number overwritten does not.
func TestR2OverwrittenIntegerTokenLimit(t *testing.T) {
	match := `"identifier":{"id":"openai.chatgpt"},"version":"1.2"`
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{
		"dup_4300_then_1":          {`[{` + match + `,"x":` + strings.Repeat("1", 4300) + `,"x":1}]`, true},
		"dup_4301_then_1":          {`[{` + match + `,"x":` + strings.Repeat("1", 4301) + `,"x":1}]`, false},
		"dup_4301_string_then_1":   {`[{` + match + `,"x":"` + strings.Repeat("1", 4301) + `","x":1}]`, true},
		"dup_4301_exponent_then_1": {`[{` + match + `,"x":` + strings.Repeat("1", 4301) + `e0,"x":1}]`, true},
		"escaped_quote_in_string":  {`[{` + match + `,"s":"a\\\"` + strings.Repeat("1", 4301) + `"}]`, true},
	} {
		_, err := ReadCodexInstallation(buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(c.body))}))
		if c.ok != (err == nil) {
			t.Errorf("%s: err=%v, python ok=%v", name, err, c.ok)
		}
	}
}

// Q41.b.R3: the token scanner now runs before parsing; malformed or truncated
// text must never panic and must still end as Unavailable.
func TestR3ScannerBeforeParserOnMalformedText(t *testing.T) {
	for _, body := range []string{
		`"`, `"\\`, `["abc\\`, `[-`, `[1e`, `[1.`, `-`, `[` + strings.Repeat("1", 4301), `["` + strings.Repeat("1", 4301),
		`[{"identifier":{"id":"openai.chatgpt"},"version":"1",`, "\x00\xff", `[1,]`, `]`, `[--1]`, `[+1]`,
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("scanner panicked on %q: %v", body, r)
				}
			}()
			if intTokenTooLong(body) && strings.Contains(body, `"`+strings.Repeat("1", 4301)) {
				t.Errorf("digits inside an unterminated string counted as an integer token: %q", body[:8])
			}
			if _, err := ReadCodexInstallation(buildHome(t, caseSpec{ContentB64: base64.StdEncoding.EncodeToString([]byte(body))})); !errors.Is(err, ErrInstallationUnavailable) {
				t.Errorf("malformed %q accepted: %v", body, err)
			}
		}()
	}
}
