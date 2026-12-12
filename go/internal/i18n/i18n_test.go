package i18n

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var translated = []string{"vi", "fr", "de", "es", "id", "th"}

func repoFile(t *testing.T, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The embedded files are copies of the repository's i18n/ tree.
func TestRepositoryCopies(t *testing.T) {
	pairs := map[string]string{"languages.json": "i18n/languages.json"}
	for _, l := range translated {
		pairs["catalog/"+l+".json"] = "i18n/catalog/" + l + ".json"
	}
	for embedded, root := range pairs {
		got, err := files.ReadFile(embedded)
		if err != nil {
			t.Fatalf("%s: %v", embedded, err)
		}
		if !bytes.Equal(got, repoFile(t, root)) {
			t.Errorf("go/internal/i18n/%s differs from %s: copy it (cp %s go/internal/i18n/%s)", embedded, root, root, embedded)
		}
	}
}

func TestLanguages(t *testing.T) {
	want := []string{"en", "zh", "vi", "fr", "de", "es", "id", "th"}
	if got := Codes(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Codes() = %v, want %v", got, want)
	}
	if Normalize("lo") != "" || Normalize("xx") != "" || Normalize("FR") != "fr" {
		t.Fatal("Normalize: lo is hidden, unknown is empty, case folds")
	}
	for header, want := range map[string]string{
		"fr-FR,fr;q=0.9,en;q=0.8": "fr", "zh-CN,zh;q=0.9": "zh", "zh-TW": "", "de;q=0.5, vi;q=0.7": "vi",
		"lo-LA": "", "pt-BR": "", "th-TH, en;q=0.1": "th", "id": "id", "es-419": "es", "": "",
	} {
		if got := NegotiateAccept(header); got != want {
			t.Errorf("NegotiateAccept(%q) = %q, want %q", header, got, want)
		}
	}
	if Base("fr") != "en" || Base("zh") != "zh" || HTMLLang("zh") != "zh-CN" || HTMLLang("th") != "th" {
		t.Fatal("Base / HTMLLang")
	}
}

var markupRes = []*regexp.Regexp{
	regexp.MustCompile(`\{[0-9]+\}`), regexp.MustCompile(`\{[a-z_]+\}`), regexp.MustCompile(`\]\([^)]*\)`),
	regexp.MustCompile("`[^`]+`"), regexp.MustCompile(`<[^>]+>`), regexp.MustCompile(`https?://[^\s)]+`),
}

// Every string of i18n/catalog/source.json is translated in every
// language, placeholders, markup, links and arrows are kept, and no
// catalog carries a key the source no longer has.
func TestCatalogsComplete(t *testing.T) {
	var source []string
	if err := json.Unmarshal(repoFile(t, "i18n/catalog/source.json"), &source); err != nil {
		t.Fatal(err)
	}
	inSource := map[string]bool{}
	for _, s := range source {
		inSource[s] = true
	}
	for _, l := range translated {
		cat := Catalog(l)
		var missing, extra, broken []string
		for _, s := range source {
			to, ok := cat[s]
			if !ok || strings.TrimSpace(to) == "" {
				missing = append(missing, s)
				continue
			}
			for _, re := range markupRes {
				a, b := re.FindAllString(s, -1), re.FindAllString(to, -1)
				sort.Strings(a)
				sort.Strings(b)
				if strings.Join(a, "\x00") != strings.Join(b, "\x00") {
					broken = append(broken, s+" => "+to)
				}
			}
			for _, arrow := range []string{"→", "↗", "←"} {
				if strings.Count(s, arrow) != strings.Count(to, arrow) {
					broken = append(broken, s+" => "+to)
				}
			}
		}
		for k := range cat {
			if !inSource[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		if len(missing) > 0 {
			t.Errorf("%s: %d source strings untranslated (add them to i18n/catalog/%s.json), first: %q", l, len(missing), l, missing[:min(5, len(missing))])
		}
		if len(broken) > 0 {
			t.Errorf("%s: %d translations change placeholders, markup, links or arrows, first: %q", l, len(broken), broken[:min(5, len(broken))])
		}
		if len(extra) > 0 {
			t.Errorf("%s: %d catalog keys are not in source.json (stale; remove them), first: %q", l, len(extra), extra[:min(5, len(extra))])
		}
	}
}

// Glossary terms: report (not fail) translations of strings that use a
// core term in English but not the agreed term (inflection makes an
// exact rule too strict for de/fr/es plurals).
func TestGlossaryReport(t *testing.T) {
	var g struct {
		Terms map[string]map[string]string `json:"terms"`
	}
	if err := json.Unmarshal(repoFile(t, "i18n/glossary.json"), &g); err != nil {
		t.Fatal(err)
	}
	for _, l := range translated {
		n := 0
		for en, to := range Catalog(l) {
			for _, term := range []string{"global_nodes_list", "service_fee", "one_click_diagnosis"} {
				if strings.Contains(strings.ToLower(en), strings.ToLower(g.Terms[term]["en"])) && !strings.Contains(strings.ToLower(to), strings.ToLower(g.Terms[term][l])) {
					n++
				}
			}
		}
		t.Logf("%s: %d translations without the agreed multi-word term", l, n)
	}
}

func testCatalog(entries map[string]string) *catalog {
	c := &catalog{exact: map[string]string{}, norm: map[string]string{}}
	for en, to := range entries {
		c.exact[en] = to
		c.norm[collapse(en)] = to
		if slotRe.MatchString(en) {
			if p, ok := compilePattern(en, to); ok {
				c.patterns = append(c.patterns, p)
			}
		}
	}
	return c
}

func withCatalog(t *testing.T, lang string, entries map[string]string) {
	t.Helper()
	catMu.Lock()
	old, had := catalog_[lang]
	catalog_[lang] = testCatalog(entries)
	catMu.Unlock()
	t.Cleanup(func() {
		catMu.Lock()
		if had {
			catalog_[lang] = old
		} else {
			delete(catalog_, lang)
		}
		catMu.Unlock()
	})
}

func TestLookupRules(t *testing.T) {
	withCatalog(t, "fr", map[string]string{
		"Sign in": "Se connecter", "Global Nodes List": "Liste mondiale des nœuds", "{0} seats left": "{0} places restantes",
		"Renews monthly": "Renouvellement mensuel", "Ended on {0}": "Terminé le {0}", "Help": "Aide",
	})
	for in, want := range map[string]string{
		"Sign in": "Se connecter", "  Sign   in ": "Se connecter", "Global Nodes List →": "Liste mondiale des nœuds →",
		"← Global Nodes List": "← Liste mondiale des nœuds", "Sign in · OpenWises": "Se connecter · OpenWises",
		"3 seats left · Renews monthly": "3 places restantes · Renouvellement mensuel", "Ended on Dec 13": "Terminé le Dec 13",
		"Unknown text": "Unknown text", "Help:": "Aide:",
	} {
		if got := T("fr", in); got != want {
			t.Errorf("T(fr, %q) = %q, want %q", in, got, want)
		}
	}
	if T("zh", "Sign in") != "Sign in" || T("en", "Sign in") != "Sign in" {
		t.Fatal("zh/en never translate")
	}
	if got := Tf("fr", "Ended on {0}", map[string]string{"0": "1 déc."}); got != "Terminé le 1 déc." {
		t.Fatalf("Tf = %q", got)
	}
}

func TestTranslateHTML(t *testing.T) {
	withCatalog(t, "de", map[string]string{
		"Sign in": "Anmelden", "Help": "Hilfe", "Search": "Suchen", "Save": "Speichern", "Page text": "Seitentext",
		"It's here": "Es ist hier", "Code": "NEIN", "Kept": "NEIN",
	})
	in := `<!doctype html><html lang="en"><head><title>Sign in · OpenWises</title><meta name="description" content="Page text"><style>.x{content:"Help"}</style></head>` +
		`<body><a href="/help?lang=en" title="Help"> Help </a><input type="search" placeholder="Search" required><input type="submit" value="Save">` +
		`<p>It&#39;s here</p><code>Code</code><span translate="no">Kept <b>Kept</b></span><span>Kept</span><script>var s="Help"</script><br/>Sign in</body></html>`
	got := string(TranslateHTML("de", []byte(in)))
	for _, want := range []string{`<html lang="de">`, `<title>Anmelden · OpenWises</title>`, `content="Seitentext"`, `.x{content:"Help"}`,
		`title="Hilfe"> Hilfe </a>`, `placeholder="Suchen" required`, `value="Speichern"`, `<p>Es ist hier</p>`, `<code>Code</code>`,
		`<span translate="no">Kept <b>Kept</b></span><span>NEIN</span>`, `var s="Help"`, `<br/>Anmelden</body>`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	links := string(TranslateHTML("de", []byte(`<a href="/help/x?lang=en&amp;role=user">x</a><a lang="en" href="?lang=en">English</a><a href="https://elsewhere.example/?lang=en">y</a><form action="/a?lang=en"><input type="hidden" name="lang" value="en"></form>`)))
	for _, want := range []string{`href="/help/x?lang=de&amp;role=user"`, `<a lang="en" href="?lang=en">`, `href="https://elsewhere.example/?lang=en"`, `action="/a?lang=de"`, `name="lang" value="de"`} {
		if !strings.Contains(links, want) {
			t.Errorf("links: missing %q in %s", want, links)
		}
	}
	if out := TranslateHTML("en", []byte(in)); string(out) != in {
		t.Fatal("en must be untouched")
	}
}

func TestWriter(t *testing.T) {
	withCatalog(t, "es", map[string]string{"Help": "Ayuda"})
	h := func(ct, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte(body))
		}
	}
	rec := httptest.NewRecorder()
	w, finish := NewWriter(rec, "es")
	h("text/html; charset=utf-8", "<p>Help</p>")(w, nil)
	finish()
	if rec.Code != http.StatusTeapot || rec.Body.String() != "<p>Ayuda</p>" || rec.Header().Get("Content-Language") != "es" {
		t.Fatalf("html: %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Language"))
	}
	rec = httptest.NewRecorder()
	w, finish = NewWriter(rec, "es")
	h("application/json", `{"t":"Help"}`)(w, nil)
	finish()
	if rec.Body.String() != `{"t":"Help"}` {
		t.Fatalf("json changed: %q", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	if w, _ := NewWriter(rec, "zh"); w != http.ResponseWriter(rec) {
		t.Fatal("zh is not wrapped")
	}
}
