package legacybrand

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpellings(t *testing.T) {
	for _, w := range []string{Title, Upper, Capital} {
		if strings.ToLower(w) != Word {
			t.Fatalf("%q is not a spelling of the word", w)
		}
	}
	if len(Word) != 7 {
		t.Fatalf("word length %d", len(Word))
	}
}

func TestFixtureRoundTrip(t *testing.T) {
	in := []byte("a " + Word + " " + Title + " " + Upper + " " + Capital + " z " + DesktopCallback)
	out := CollapseFixture(append([]byte{}, in...))
	if bytes.Contains(bytes.ToLower(out), []byte(Word)) {
		t.Fatalf("collapse left the word: %s", out)
	}
	if !bytes.Equal(ExpandFixture(out), in) {
		t.Fatalf("round trip: %s", ExpandFixture(out))
	}
	for _, p := range placeholders {
		if strings.Contains(strings.ToLower(p.mark), Word) {
			t.Fatalf("placeholder %q spells the word", p.mark)
		}
	}
}

func TestReadFixture(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(`{"id":"@@LB@@-desktop","h":"X-@@LBC@@-Client-Ip"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFixture(p)
	if err != nil || string(got) != `{"id":"`+DesktopClientID+`","h":"X-`+Capital+`-Client-Ip"}` {
		t.Fatalf("%s %v", got, err)
	}
	if _, err := ReadFixture(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file read")
	}
}
