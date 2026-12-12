package ideextensions

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

const fixtureSHA256 = "4abea4e64bebf805ea18e6b701e0325e9fb94bc106e69eb8af636fe03bad23a0"

type oracle struct {
	Python            string            `json:"python"`
	SourceCommit      string            `json:"source_commit"`
	SourceSHA256      map[string]string `json:"source_sha256"`
	DefaultExtensions []string          `json:"default_extensions"`
	Seed              map[string]struct {
		Results      []string `json:"results"`
		HelperErrors []string `json:"helper_errors"`
		Rows         [][]any  `json:"rows"`
		FileMode     string   `json:"file_mode"`
		DirMode      string   `json:"dir_mode"`
	} `json:"seed"`
	VSIX map[string]struct {
		ArgvShape    []string `json:"argv_shape"`
		Mode         string   `json:"mode"`
		NamePrefix   []string `json:"name_prefix_suffix"`
		Manifest     string   `json:"manifest"`
		ContentTypes string   `json:"content_types"`
		Entries      []struct {
			Name         string `json:"name"`
			CompressType int    `json:"compress_type"`
			SHA256       string `json:"sha256"`
			Size         int    `json:"size"`
		} `json:"entries"`
		Result       bool `json:"result"`
		RemovedAfter bool `json:"removed_after"`
	} `json:"vsix"`
	InstallPlan []struct {
		InstalledVersion any  `json:"installed_version"`
		Pinned           bool `json:"pinned"`
		ArtifactVerified bool `json:"artifact_verified"`
		Result           struct {
			Action                  string `json:"action"`
			Reason                  string `json:"reason"`
			ExtensionID             string `json:"extension_id"`
			Version                 string `json:"version"`
			SHA256                  string `json:"sha256"`
			ChangesGlobalAutoUpdate bool   `json:"changes_global_auto_update"`
			Error                   string `json:"error"`
		} `json:"result"`
	} `json:"install_plan"`
	WorkerContext map[string]struct {
		Settings struct {
			BaseURL          string   `json:"base_url"`
			GatewayPublicURL string   `json:"gateway_public_url"`
			GatewayCmd       []string `json:"gateway_cmd"`
			DataDir          string   `json:"data_dir"`
			ConfigDir        string   `json:"config_dir"`
			GatewayTimeout   float64  `json:"gateway_timeout"`
			IDEEnabled       bool     `json:"ide_enabled"`
			SSHUserPrefix    string   `json:"ssh_user_prefix"`
		} `json:"settings"`
		Result []string `json:"result"`
		Error  string   `json:"error"`
	} `json:"worker_context"`
	JSONRoundTrip []struct {
		Text     *string `json:"text"`
		BytesHex *string `json:"bytes_hex"`
		Dumps    *string `json:"dumps"`
		Error    string  `json:"error"`
	} `json:"json_roundtrip"`
}

func loadOracle(t *testing.T) oracle {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "ideextensions", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != fixtureSHA256 {
		t.Fatal("source oracle fixture bytes changed")
	}
	var o oracle
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	if o.SourceCommit != "83c277dd0d078777591edfcb5de7e6d40a6b60ed" {
		t.Fatal("wrong source commit")
	}
	return o
}

// The bundled resources must be the exact bytes the oracle hashed.
func platformApp(t *testing.T, o oracle) string {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "platform")
	for rel, want := range o.SourceSHA256 {
		raw, err := os.ReadFile(filepath.Join(dir, rel))
		if os.IsNotExist(err) {
			t.Skipf("platform source %s is not in this tree (public node export)", rel)
		}
		if err != nil {
			t.Fatal(err)
		}
		if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != want {
			t.Fatalf("source %s changed since the oracle", rel)
		}
	}
	return filepath.Join(dir, "app")
}

func TestDefaultExtensionsMatchSource(t *testing.T) {
	o := loadOracle(t)
	got := DefaultExtensions()
	if fmt.Sprint(got) != fmt.Sprint(o.DefaultExtensions) {
		t.Fatalf("defaults = %v, want %v", got, o.DefaultExtensions)
	}
	got[0] = "mutated"
	if DefaultExtensions()[0] == "mutated" {
		t.Fatal("defaults are mutable")
	}
}

func TestInstallPlanMatrix(t *testing.T) {
	o := loadOracle(t)
	typeEnforced := 0
	for _, c := range o.InstallPlan {
		var v *string
		switch x := c.InstalledVersion.(type) {
		case nil:
		case string:
			v = &x
		default:
			typeEnforced++ // a non-string version cannot be expressed in Go
			continue
		}
		p, err := PlanExtensionInstall(v, c.Pinned, c.ArtifactVerified)
		if c.Result.Error != "" {
			if !errors.Is(err, ErrInvalidMetadata) || c.Result.Error != "CodexConfigError: "+ErrInvalidMetadata.Error() {
				t.Errorf("%v/%v/%v: err=%v want %s", c.InstalledVersion, c.Pinned, c.ArtifactVerified, err, c.Result.Error)
			}
			continue
		}
		want := InstallPlan{c.Result.Action, c.Result.Reason, c.Result.ExtensionID, c.Result.Version, c.Result.SHA256, c.Result.ChangesGlobalAutoUpdate}
		if err != nil || p != want {
			t.Errorf("%v/%v/%v: %+v %v, want %+v", c.InstalledVersion, c.Pinned, c.ArtifactVerified, p, err, want)
		}
	}
	if typeEnforced != 4 {
		t.Fatalf("type-enforced rows = %d, want the 4 integer-version rows", typeEnforced)
	}
}

func TestJSONRoundTripMatchesPython(t *testing.T) {
	o := loadOracle(t)
	for _, c := range o.JSONRoundTrip {
		var v *pyValue
		var err error
		label := ""
		if c.Text != nil {
			label = *c.Text
			v, err = pyLoadsText(*c.Text)
		} else {
			label = *c.BytesHex
			b, _ := hex.DecodeString(*c.BytesHex)
			v, err = pyLoadsBytes(b)
		}
		if c.Error != "" {
			if err == nil {
				t.Errorf("%q: accepted, Python raised %s", label, c.Error)
			}
			continue
		}
		if err != nil || pyDumps(v) != *c.Dumps {
			t.Errorf("%q: got %v %v, want %s", label, err, func() string {
				if v == nil {
					return ""
				}
				return pyDumps(v)
			}(), *c.Dumps)
		}
	}
}

// Each fixture case's initial state, written exactly as the oracle wrote it.
type seedSetup func(t *testing.T, home, storage string)

func mkItemTable(items map[string]string, blob bool) seedSetup {
	return func(t *testing.T, home, storage string) {
		if err := os.MkdirAll(storage, 0o777); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", "file:"+filepath.Join(storage, "state.vscdb"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("CREATE TABLE ItemTable(key TEXT UNIQUE, value BLOB)"); err != nil {
			t.Fatal(err)
		}
		for k, v := range items {
			var arg any = v
			if blob {
				arg = []byte(v)
			}
			if _, err := db.Exec("INSERT INTO ItemTable VALUES(?,?)", k, arg); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func seedSetups() map[string]seedSetup {
	D, V := keyDisabled, keyViews
	return map[string]seedSetup{
		"no_storage_dir": func(t *testing.T, home, storage string) {
			if err := os.MkdirAll(filepath.Dir(storage), 0o777); err != nil {
				t.Fatal(err)
			}
		},
		"empty_table":                       mkItemTable(nil, false),
		"preserve_other_disabled":           mkItemTable(map[string]string{D: `[{"id": "some.extension"}]`}, false),
		"already_disabled_case_insensitive": mkItemTable(map[string]string{D: `[{"id": "anthropic.claude-code"}]`}, false),
		"disabled_item_without_id":          mkItemTable(map[string]string{D: `[{"uuid": "x"}]`}, false),
		"views_custom_testing_pinned": mkItemTable(map[string]string{V: `[{"id": "workbench.view.explorer", "pinned": true, "visible": true, "order": 0}, ` +
			`{"id": "workbench.view.testing", "pinned": true, "visible": true, "order": 7, "extra": "kept"}]`}, false),
		"views_without_testing": mkItemTable(map[string]string{V: `[{"id": "workbench.view.scm", "pinned": true}]`}, false),
		"views_not_list":        mkItemTable(map[string]string{D: `[{"id": "some.extension"}]`, V: `{"id": "x"}`}, false),
		"unrelated_keys_kept":   mkItemTable(map[string]string{"other.key": "v1", "blobkey": "raw"}, false),
		"blob_values":           mkItemTable(map[string]string{D: `[{"id": "b.ext"}]`}, true),
		"unicode_in_existing":   mkItemTable(map[string]string{D: "[{\"id\": \"x.\u00e9t\u00e9\"}]"}, false),
		"state_file_symlink": func(t *testing.T, home, storage string) {
			if err := os.MkdirAll(storage, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "elsewhere.db"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, "elsewhere.db"), filepath.Join(storage, "state.vscdb")); err != nil {
				t.Fatal(err)
			}
		},
		"storage_dir_symlink": func(t *testing.T, home, storage string) {
			if err := os.MkdirAll(filepath.Join(home, "real-gs"), 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(storage), 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, "real-gs"), storage); err != nil {
				t.Fatal(err)
			}
		},
	}
}

func readRows(t *testing.T, path string) [][]any {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT key, value, typeof(value) FROM ItemTable ORDER BY key")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := [][]any{}
	for rows.Next() {
		var k, typ string
		var v any
		if err := rows.Scan(&k, &v, &typ); err != nil {
			t.Fatal(err)
		}
		var text any
		switch x := v.(type) {
		case string:
			text = x
		case []byte:
			text = map[string]any{"blob_hex": hex.EncodeToString(x)}
		}
		pyType := map[string]string{"text": "str", "blob": "bytes"}[typ]
		out = append(out, []any{k, text, pyType})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func modeOf(t *testing.T, p string) string {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	return fmt.Sprintf("0o%o", fi.Mode().Perm())
}

func TestSeedDisabledAtMatchesSourceStates(t *testing.T) {
	o := loadOracle(t)
	setups := seedSetups()
	if len(setups) != len(o.Seed) {
		t.Fatalf("setups %d != oracle cases %d", len(setups), len(o.Seed))
	}
	for name, want := range o.Seed {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			storage := filepath.Join(home, ".local/share/code-server/User/globalStorage")
			setups[name](t, home, storage)
			for i, w := range want.Results {
				err := SeedDisabledAt(context.Background(), home)
				if w == "ok" {
					if err != nil {
						t.Fatalf("run %d: %v", i, err)
					}
					continue
				}
				if !errors.Is(err, ErrSeed) || !strings.HasPrefix(w, "IdeError: "+ErrSeed.Error()) {
					t.Fatalf("run %d: err=%v want %s", i, err, w)
				}
				for _, h := range want.HelperErrors {
					cause := strings.TrimPrefix(h, "RuntimeError: ")
					if !strings.Contains(err.Error(), cause) && cause != h {
						t.Fatalf("cause %q not reported in %v", cause, err)
					}
				}
			}
			db := filepath.Join(storage, "state.vscdb")
			if want.Rows != nil {
				got, _ := json.Marshal(readRows(t, db))
				exp, _ := json.Marshal(want.Rows)
				if !bytes.Equal(got, exp) {
					t.Fatalf("rows:\n got %s\nwant %s", got, exp)
				}
			}
			if want.FileMode != "" && modeOf(t, db) != want.FileMode {
				t.Fatalf("file mode %s, want %s", modeOf(t, db), want.FileMode)
			}
			if want.DirMode != "" && modeOf(t, storage) != want.DirMode {
				t.Fatalf("dir mode %s, want %s", modeOf(t, storage), want.DirMode)
			}
			if name == "state_file_symlink" {
				if fi, err := os.Stat(filepath.Join(home, "elsewhere.db")); err != nil || fi.Size() != 0 {
					t.Fatal("symlink target was written")
				}
			}
			if name == "storage_dir_symlink" {
				if entries, _ := os.ReadDir(filepath.Join(home, "real-gs")); len(entries) != 0 {
					t.Fatal("symlinked storage directory was written")
				}
			}
		})
	}
}

func TestBuildVSIXMatchesSourcePackages(t *testing.T) {
	o := loadOracle(t)
	app := platformApp(t, o)
	for kind, dir := range map[string]string{"layout": "ide_layout", "claude_startup": "ide_startup"} {
		want := o.VSIX[kind]
		v, err := BuildVSIX(kind, filepath.Join(app, dir))
		if err != nil {
			t.Fatal(err)
		}
		if v.Manifest != want.Manifest || v.ContentTypes != want.ContentTypes ||
			!strings.HasPrefix(v.TempPrefix, want.NamePrefix[0]+"-") || want.NamePrefix[1] != ".vsix" {
			t.Fatalf("%s manifest/content types/prefix differ", kind)
		}
		zr, err := zip.NewReader(bytes.NewReader(v.Archive), int64(len(v.Archive)))
		if err != nil {
			t.Fatal(err)
		}
		if len(zr.File) != len(want.Entries) {
			t.Fatalf("%s entries %d, want %d", kind, len(zr.File), len(want.Entries))
		}
		for i, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(rc)
			if cerr := rc.Close(); err != nil || cerr != nil {
				t.Fatal(err, cerr)
			}
			h := sha256.Sum256(data)
			w := want.Entries[i]
			if f.Name != w.Name || int(f.Method) != w.CompressType || hex.EncodeToString(h[:]) != w.SHA256 || len(data) != w.Size {
				t.Fatalf("%s entry %d = %s/%d/%d, want %+v", kind, i, f.Name, f.Method, len(data), w)
			}
		}
	}
	if _, err := BuildVSIX("unknown", app); !errors.Is(err, ErrVSIX) {
		t.Fatalf("unknown kind = %v", err)
	}
}

func TestWorkerContextMatchesSource(t *testing.T) {
	o := loadOracle(t)
	for name, c := range o.WorkerContext {
		s := c.Settings
		got, err := WorkerContext(Settings{s.BaseURL, s.GatewayPublicURL, s.GatewayCmd, s.DataDir, s.ConfigDir, s.GatewayTimeout, s.IDEEnabled, s.SSHUserPrefix})
		if c.Error != "" {
			msg := strings.TrimPrefix(c.Error, "ValueError: ")
			if err == nil || err.Error() != msg {
				t.Errorf("%s: err=%v, want %q", name, err, msg)
			}
			continue
		}
		if err != nil || strings.Join(got, "\x00") != strings.Join(c.Result, "\x00") {
			t.Errorf("%s:\n got %q %v\nwant %q", name, got, err, c.Result)
		}
	}
}
