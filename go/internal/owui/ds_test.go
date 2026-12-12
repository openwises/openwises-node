package owui

import (
	"strings"
	"testing"
)

func TestInitials(t *testing.T) {
	for _, c := range []struct{ name, email, want string }{
		{"", "managed-member-01@example.invalid", "MM"},
		{"Kris Wu", "k@x.io", "KW"},
		{"", "hello@x.io", "H"},
		{"王小明", "", "王"},
		{"", "", "?"},
		{"", "<b>@x", "B"},
	} {
		if got := Initials(c.name, c.email); got != c.want {
			t.Errorf("Initials(%q,%q)=%q want %q", c.name, c.email, got, c.want)
		}
	}
}

func TestAvatarStableAndEscaped(t *testing.T) {
	a, b := Avatar("", "a@b.c"), Avatar("", "a@b.c")
	if a != b || !strings.Contains(a, `aria-hidden="true"`) || !strings.Contains(a, `class="ds-avatar"`) {
		t.Fatalf("avatar: %s", a)
	}
	if h := AvatarHue("x"); h < 1 || h > 6 {
		t.Fatalf("hue %d", h)
	}
	if p := Pill(PillStrong, "<x>"); !strings.Contains(p, "ds-pill--strong") || strings.Contains(p, "<x>") {
		t.Fatalf("pill: %s", p)
	}
}

func TestSparkline(t *testing.T) {
	if Sparkline([]float64{1}) != "" {
		t.Fatal("one point must render nothing")
	}
	s := Sparkline([]float64{1, 3, 2, 2})
	if !strings.Contains(s, "<polyline") || !strings.Contains(s, "<circle") {
		t.Fatal(s)
	}
	if st := Stat("Paid", "$1", "2 orders", s); !strings.Contains(st, "ds-stat-v") {
		t.Fatal(st)
	}
}
