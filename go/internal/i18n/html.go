package i18n

import (
	"bytes"
	stdhtml "html"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// Elements whose content is never translated.
var skipElements = map[string]bool{
	"script": true, "style": true, "code": true, "pre": true, "textarea": true,
	"kbd": true, "samp": true, "var": true, "svg": true, "math": true, "template": true,
}

// Attributes people read.
var textAttrs = map[string]bool{"title": true, "placeholder": true, "aria-label": true, "alt": true, "aria-description": true, "data-tooltip": true, "data-none": true}

// Meta tags whose content is page text.
var metaText = map[string]bool{
	"description": true, "og:title": true, "og:description": true,
	"twitter:title": true, "twitter:description": true, "application-name": false,
}

// TranslateHTML translates an English HTML document (or fragment) into
// lang: every text node outside script/style/code/pre/textarea and
// outside elements marked translate="no", the readable attributes
// (title, placeholder, aria-label, alt), the value of button-like inputs
// and the description / og:* meta content. Whitespace around a text is
// kept; <html lang> becomes lang. Markup that is not translated is copied
// byte for byte. zh, en and unknown codes return doc unchanged.
func TranslateHTML(lang string, doc []byte) []byte {
	return translateHTML(get(lang), lang, doc)
}

// TranslateHTMLStrict is TranslateHTML with whole-string entries only
// (catalog.strict): no half-translated labels (admin pages, batch 6).
func TranslateHTMLStrict(lang string, doc []byte) []byte {
	c := get(lang)
	if c == nil {
		return doc
	}
	sc := *c
	sc.strict = true
	return translateHTML(&sc, lang, doc)
}

func translateHTML(c *catalog, lang string, doc []byte) []byte {
	if c == nil {
		return doc
	}
	z := html.NewTokenizer(bytes.NewReader(doc))
	var out bytes.Buffer
	out.Grow(len(doc) + len(doc)/4)
	skipName, skipDepth := "", 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			// io.EOF or a tokenizer error: copy what is left unread.
			out.Write(z.Raw())
			break
		}
		raw := z.Raw()
		switch tt {
		case html.TextToken:
			if skipDepth > 0 {
				out.Write(raw)
				continue
			}
			out.Write(translateText(c, raw))
		case html.StartTagToken, html.SelfClosingTagToken:
			nameB, hasAttr := z.TagName()
			name := string(nameB)
			if skipDepth > 0 {
				if name == skipName && tt == html.StartTagToken {
					skipDepth++
				}
				out.Write(raw)
				continue
			}
			var attrs []html.Attribute
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs = append(attrs, html.Attribute{Key: string(k), Val: string(v)})
			}
			noTranslate := false
			for _, a := range attrs {
				// translate="no", or text marked as another language (the
				// language menu's own names)
				if a.Key == "translate" && strings.EqualFold(a.Val, "no") || a.Key == "lang" && name != "html" {
					noTranslate = true
				}
			}
			if tt == html.StartTagToken && (skipElements[name] || noTranslate) && !voidElement(name) {
				skipName, skipDepth = name, 1
			}
			if noTranslate {
				out.Write(raw)
				continue
			}
			if changed, tag := translateTag(c, lang, name, attrs, tt == html.SelfClosingTagToken); changed {
				out.WriteString(tag)
			} else {
				out.Write(raw)
			}
		case html.EndTagToken:
			if skipDepth > 0 {
				nameB, _ := z.TagName()
				if string(nameB) == skipName {
					skipDepth--
				}
			}
			out.Write(raw)
		default:
			out.Write(raw)
		}
	}
	return out.Bytes()
}

func voidElement(name string) bool {
	switch name {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr":
		return true
	}
	return false
}

func hasLetter(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

// translateText translates one raw (escaped) text token, keeping the
// whitespace around it.
func translateText(c *catalog, raw []byte) []byte {
	s := string(raw)
	core := strings.TrimSpace(s)
	if core == "" || !hasLetter(core) {
		return raw
	}
	text := stdhtml.UnescapeString(core)
	out, ok := c.lookup(text, 0)
	if !ok || out == text {
		return raw
	}
	lead := s[:strings.Index(s, core)]
	trail := s[len(lead)+len(core):]
	return []byte(lead + escapeText(out) + trail)
}

func escapeText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func translateAttr(c *catalog, v string) (string, bool) {
	if strings.TrimSpace(v) == "" || !hasLetter(v) {
		return v, false
	}
	out, ok := c.lookup(v, 0)
	if !ok || out == v {
		return v, false
	}
	return out, true
}

var langParam = regexp.MustCompile(`([?&])lang=en(&|#|$)`)

// KeepLanguage rewrites a same-site link that pins English (?lang=en,
// what the zh/en page code writes for every non-Chinese page) to lang, so
// following a link keeps the visitor's language. Other hosts and links
// without lang=en are returned unchanged.
func KeepLanguage(lang, link string) string {
	if !Translated(lang) || !strings.Contains(link, "lang=en") {
		return link
	}
	if strings.Contains(link, "://") || strings.HasPrefix(link, "//") {
		host := link[strings.Index(link, "//")+2:]
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if host != "openwises.com" && !strings.HasSuffix(host, ".openwises.com") {
			return link
		}
	}
	return langParam.ReplaceAllString(link, "${1}lang="+lang+"${2}")
}

// translateTag returns the rebuilt start tag when an attribute changed.
func translateTag(c *catalog, lang, name string, attrs []html.Attribute, selfClosing bool) (bool, string) {
	changed := false
	inputType, metaKey, inputName := "", "", ""
	switcher := false // a language-switch link keeps its own target
	for _, a := range attrs {
		switch a.Key {
		case "lang", "data-lang", "hreflang":
			switcher = true
		}
		if name == "input" && a.Key == "name" {
			inputName = a.Val
		}
		switch a.Key {
		case "type":
			inputType = strings.ToLower(a.Val)
		case "name", "property":
			if name == "meta" {
				metaKey = strings.ToLower(a.Val)
			}
		}
	}
	for i, a := range attrs {
		switch {
		case (a.Key == "href" || a.Key == "action" || a.Key == "formaction") && !switcher:
			if v := KeepLanguage(lang, a.Val); v != a.Val {
				attrs[i].Val, changed = v, true
			}
		case name == "input" && inputType == "hidden" && inputName == "lang" && a.Key == "value" && a.Val == "en":
			attrs[i].Val, changed = lang, true
		case name == "html" && a.Key == "lang":
			if v := HTMLLang(lang); v != a.Val {
				attrs[i].Val, changed = v, true
			}
		case textAttrs[a.Key],
			a.Key == "value" && name == "input" && (inputType == "submit" || inputType == "button" || inputType == "reset"),
			a.Key == "content" && name == "meta" && metaText[metaKey]:
			if v, ok := translateAttr(c, a.Val); ok {
				attrs[i].Val, changed = v, true
			}
		}
	}
	if !changed {
		return false, ""
	}
	var b strings.Builder
	b.WriteString("<" + name)
	for _, a := range attrs {
		b.WriteString(" " + a.Key)
		if a.Val != "" || a.Key == "value" || a.Key == "content" || textAttrs[a.Key] {
			b.WriteString(`="` + stdhtml.EscapeString(a.Val) + `"`)
		}
	}
	if selfClosing {
		b.WriteString("/")
	}
	b.WriteString(">")
	return true, b.String()
}
