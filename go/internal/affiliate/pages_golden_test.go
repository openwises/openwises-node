package affiliate_test

// Golden replay for the affiliate page layer against
// fixtures/affiliate/pages.json, generated from the real Python
// implementation (website/affiliate_pages.py) on production main by
// fixtures/generate_adminpages_golden.py. The fixture carries the
// seed SQL, so this test builds the same database the Python side
// rendered from.

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/portal"
)

type pagesFixture struct {
	Now     int64
	SeedSQL []string
	Cases   map[string]map[string]any
}

type portalPort struct{ a *portal.Accounts }

func (p portalPort) DB() *sql.DB    { return p.a.DB() }
func (p portalPort) Now() int64     { return p.a.Now() }
func (p portalPort) Origin() string { return p.a.Origin }

func loadPagesFixture(t *testing.T) *pagesFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "affiliate", "pages.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Now     int64                     `json:"now"`
		SeedSQL []string                  `json:"seed_sql"`
		Cases   map[string]map[string]any `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &pagesFixture{Now: doc.Now, SeedSQL: doc.SeedSQL, Cases: doc.Cases}
}

func TestAffiliatePagesGolden(t *testing.T) {
	f := loadPagesFixture(t)
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	acc, err := portal.Open(root, portal.PlaneCustomer, "https://openwises.com")
	if err != nil {
		t.Fatal(err)
	}
	defer acc.Close()
	acc.Clock = func() int64 { return f.Now }
	if _, err := directory.NewDirectory(acc); err != nil {
		t.Fatal(err)
	}
	svc, err := affiliate.NewService(portalPort{acc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range f.SeedSQL {
		for _, part := range strings.Split(stmt, ";\n") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if _, err := acc.DB().Exec(part); err != nil {
				t.Fatalf("seed %q: %v", part[:min(60, len(part))], err)
			}
		}
	}
	html := func(name string) string {
		return f.Cases[name]["html"].(string)
	}
	for _, tc := range []struct {
		name string
		got  func() (string, error)
	}{
		{"user_alice_zh", func() (string, error) { return affiliate.RenderUser(ctx, svc, "u_alice", "CSRF", "zh") }},
		{"user_alice_en", func() (string, error) { return affiliate.RenderUser(ctx, svc, "u_alice", "CSRF", "en") }},
		{"user_bob_zh", func() (string, error) { return affiliate.RenderUser(ctx, svc, "u_bob", "CSRF", "zh") }},
		{"admin_zh", func() (string, error) { return affiliate.RenderAdmin(ctx, svc, "CSRF", "zh") }},
		{"admin_en", func() (string, error) { return affiliate.RenderAdmin(ctx, svc, "CSRF", "en") }},
	} {
		got, err := tc.got()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if want := html(tc.name); got != want {
			t.Fatalf("%s HTML mismatch:\n got: %s\nwant: %s", tc.name, got, want)
		}
	}
	for _, tc := range []struct{ name, code string }{
		{"click_known", "ALICE123"},
		{"click_unknown", "NOPE99"},
		{"click_suspended", "BOB456"},
	} {
		token, err := svc.RecordClick(ctx, tc.code, "203.0.113.9", "UA", map[string]string{
			"click_known": "https://example.com",
		}[tc.name])
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		want := f.Cases[tc.name]["result"].(map[string]any)["token_issued"].(bool)
		if (token != "") != want {
			t.Fatalf("%s: token issued = %v, want %v", tc.name, token != "", want)
		}
	}
}
