package instanceweb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Inline Chinese texts in the Go sources (1.0.17 review, coordinator 11-23).
// A Chinese literal that is a translation key (langdata/en.json) is covered
// by TestUI8TableCoversTemplates. Every other one must be listed, with its
// kind, in testdata/cjk_review.json:
//
//	pair      zh half of an inline zh/en pair whose English goes to 8 languages
//	api       owner/desktop API message_zh (clients localise by error code)
//	internal  logs, audit details, regexps, doc file names: not shown as UI
//	zh-text   shown to people, still zh/en only: 1.0.18 backlog
//
// A new unlisted literal fails, and so does a listed one that is gone.
// CJK_REVIEW_WRITE=1 rewrites the file (keeps kinds already set).
type cjkReviewItem struct {
	File string `json:"file"`
	Text string `json:"text"`
	Kind string `json:"kind"`
}

var cjkCallRE = regexp.MustCompile(`([A-Za-z_][\w.]*)\([^()]*$`)

func cjkGuessKind(prefix string) string {
	fn := ""
	if m := cjkCallRE.FindStringSubmatch(prefix); m != nil {
		fn = m[1]
	}
	switch {
	case fn == "a.nodeText" || fn == "mailf":
		return "pair"
	case fn == "ownerErr" || fn == "ownerJSON":
		return "api"
	case strings.Contains(fn, "log") || strings.Contains(fn, "audit") || strings.HasPrefix(fn, "regexp.") ||
		fn == "opsDoc" || fn == "miscPyQuote" || fn == "a.distPut":
		return "internal"
	}
	return "zh-text"
}

func TestCJKInlineReview(t *testing.T) {
	raw, err := langFS.ReadFile("langdata/en.json")
	if err != nil {
		t.Fatal(err)
	}
	enT := map[string]string{}
	if err := json.Unmarshal(raw, &enT); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "cjk_review.json")
	var listed []cjkReviewItem
	if b, err := legacybrand.ReadFixture(path); err == nil {
		if err := json.Unmarshal(b, &listed); err != nil {
			t.Fatal(err)
		}
	}
	known := map[string]string{}
	for _, it := range listed {
		known[it.File+"\x00"+it.Text] = it.Kind
	}
	files, _ := filepath.Glob("*.go")
	found := map[string]cjkReviewItem{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(src)
		for _, ix := range goStringLit.FindAllStringIndex(s, -1) {
			text, err := strconv.Unquote(s[ix[0]:ix[1]])
			if err != nil || !hasHan(text) || enT[text] != "" {
				continue
			}
			ls := strings.LastIndexByte(s[:ix[0]], '\n') + 1
			k := f + "\x00" + text
			kind := known[k]
			if kind == "" {
				kind = cjkGuessKind(s[ls:ix[0]])
			}
			found[k] = cjkReviewItem{File: f, Text: text, Kind: kind}
		}
	}
	if os.Getenv("CJK_REVIEW_WRITE") == "1" {
		out := make([]cjkReviewItem, 0, len(found))
		for _, it := range found {
			out = append(out, it)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].File != out[j].File {
				return out[i].File < out[j].File
			}
			return out[i].Text < out[j].Text
		})
		b, _ := json.MarshalIndent(out, "", " ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	for k, it := range found {
		if _, ok := known[k]; !ok {
			t.Errorf("%s: new inline Chinese text %q: give it an en.json key (8 languages) or list it in testdata/cjk_review.json", it.File, it.Text)
		}
	}
	for _, it := range listed {
		if _, ok := found[it.File+"\x00"+it.Text]; !ok {
			t.Errorf("testdata/cjk_review.json: %s %q is gone; remove the entry", it.File, it.Text)
		}
		switch it.Kind {
		case "pair", "api", "internal", "zh-text":
		default:
			t.Errorf("testdata/cjk_review.json: %s %q has kind %q", it.File, it.Text, it.Kind)
		}
	}
}
