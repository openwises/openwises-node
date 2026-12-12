package upstreamseats

import (
	"strings"
	"testing"
)

const sample = `[
 {"agent":"claude","user":"alice@example.com","plan":"max","active":true,"on":true,"windows":[]},
 {"agent":"codex","user":"bob@example.com","plan":"pro","active":true,"on":true,"windows":[]},
 {"agent":"codex","user":"team@example.com","plan":"team","active":false,"on":true,"windows":[]},
 {"agent":"claude","user":"old@example.com","plan":"pro","lapsed":"2026-11-01","windows":[]},
 {"agent":"copilot","user":"gh","plan":"business","windows":[]}
]`

func find(t *testing.T, accts []Account, label string) Account {
	t.Helper()
	for _, a := range accts {
		if strings.HasPrefix(a.Label, label) {
			return a
		}
	}
	t.Fatalf("%s not in %+v", label, accts)
	return Account{}
}

func TestDetectAndCount(t *testing.T) {
	accts, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != 4 { // copilot carries no seats
		t.Fatalf("%+v", accts)
	}
	for _, a := range accts {
		if strings.Contains(a.Label, "alice@") || strings.Contains(a.ID, "@") {
			t.Fatalf("user not masked: %+v", a)
		}
	}
	rep := Compute(accts, nil, 2)
	// Claude max counted as 5x (4), Codex Pro 5, team unknown 0, lapsed 0
	if rep.Cap != 9 || rep.Verified {
		t.Fatalf("%+v", rep)
	}
	line, warn := rep.Line("zh")
	if line != "上游席位：最多 9 个（Claude Max 5x ×1 = 4，Codex Pro ×1 = 5），已用 2 个。" {
		t.Fatal(line)
	}
	for _, w := range []string{"无法自动区分 Max 5x / Ultra", "套餐无法识别", "需要重新登录"} {
		if !strings.Contains(warn, w) {
			t.Fatalf("warning %q missing: %s", w, warn)
		}
	}
	line, _ = rep.Line("en")
	if line != "Upstream seats: up to 9 (Claude Max 5x ×1 = 4, Codex Pro ×1 = 5); 2 in use." {
		t.Fatal(line)
	}
	// the owner declares the Claude account as 20x and the team account as Codex Plus
	claude, team := find(t, accts, "Claude · al"), find(t, accts, "Codex · te")
	stored, err := Declare("", claude, "claude-ultra")
	if err != nil {
		t.Fatal(err)
	}
	if stored, err = Declare(stored, team, "codex-plus"); err != nil {
		t.Fatal(err)
	}
	if _, err := Declare(stored, team, "claude-pro"); err == nil {
		t.Fatal("a Claude tier was accepted for a Codex account")
	}
	rep = Compute(accts, ParseDeclared(stored), 17)
	if rep.Cap != 8+5+1 || rep.Verified {
		t.Fatalf("%+v", rep)
	}
	line, warn = rep.Line("zh")
	if !strings.Contains(line, "超出 3 个，请勿再售") || !strings.Contains(warn, "2 个账号使用你设定的套餐") {
		t.Fatal(line, warn)
	}
	// clearing a declaration goes back to detection
	if stored, _ = Declare(stored, claude, ""); strings.Contains(stored, claude.ID) {
		t.Fatal(stored)
	}
}

func TestVerifiedOnlyWhenAllDetected(t *testing.T) {
	accts, _ := Parse(`[{"agent":"claude","user":"a@x","plan":"pro"},{"agent":"codex","user":"b@x","plan":"plus"}]`)
	rep := Compute(accts, nil, 0)
	if !rep.Verified || rep.Cap != 2 {
		t.Fatalf("%+v", rep)
	}
	if _, w := rep.Line("en"); w != "" {
		t.Fatal(w)
	}
	if rep := Compute(nil, nil, 3); rep.Verified || rep.Cap != 0 {
		t.Fatalf("%+v", rep)
	} else if l, _ := rep.Line("en"); !strings.Contains(l, "no Claude / Codex subscription") || !strings.Contains(l, "3 over") {
		t.Fatal(l)
	}
	if _, err := Parse("not json"); err != ErrUnreadable {
		t.Fatal(err)
	}
}
