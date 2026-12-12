package instanceweb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The node's language list matches i18n/languages.json (visible languages,
// menu order, English fallback) once that file is in the repository.
func TestSiteLanguagesMatchRepository(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "i18n", "languages.json"))
	if os.IsNotExist(err) {
		t.Skip("i18n/languages.json not in this tree yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Fallback  string `json:"fallback"`
		Languages []struct {
			Code    string `json:"code"`
			Order   int    `json:"order"`
			Visible bool   `json:"visible"`
		} `json:"languages"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	var want []string
	best := map[int]string{}
	for _, l := range d.Languages {
		if l.Visible {
			best[l.Order] = l.Code
		}
	}
	for i := 1; i <= len(d.Languages); i++ {
		if c, ok := best[i]; ok {
			want = append(want, c)
		}
	}
	if d.Fallback != "en" || len(want) != len(SiteLanguages) {
		t.Fatalf("languages.json %v (fallback %q), node %v", want, d.Fallback, SiteLanguages)
	}
	for i := range want {
		if want[i] != SiteLanguages[i] {
			t.Fatalf("order: languages.json %v, node %v", want, SiteLanguages)
		}
	}
}
