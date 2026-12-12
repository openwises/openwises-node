package i18n

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// Writer translates an English text/html response into a translated
// language (TranslateHTML) before it leaves; any other response (JSON,
// scripts, redirects without a body, downloads) passes through
// untouched. The decision is taken at the first WriteHeader/Write from
// the Content-Type set by then. Call Finish when the handler returns.
type Writer struct {
	w       http.ResponseWriter
	lang    string
	decided bool
	buffer  bool
	status  int
	buf     bytes.Buffer
	done    bool
	strict  bool
}

// NewWriter wraps w for lang; when lang is not a translated language it
// returns w itself and a no-op finish.
func NewWriter(w http.ResponseWriter, lang string) (http.ResponseWriter, func()) {
	if !Translated(lang) {
		return w, func() {}
	}
	tw := &Writer{w: w, lang: lang}
	return tw, tw.Finish
}

// NewStrictWriter is NewWriter translating whole strings only
// (TranslateHTMLStrict): admin pages.
func NewStrictWriter(w http.ResponseWriter, lang string) (http.ResponseWriter, func()) {
	if !Translated(lang) {
		return w, func() {}
	}
	tw := &Writer{w: w, lang: lang, strict: true}
	return tw, tw.Finish
}

func (t *Writer) Header() http.Header { return t.w.Header() }

func (t *Writer) decide() {
	if t.decided {
		return
	}
	t.decided = true
	h := t.w.Header()
	ct := strings.ToLower(h.Get("Content-Type"))
	t.buffer = strings.HasPrefix(ct, "text/html") && h.Get("Content-Encoding") == ""
	if t.buffer {
		h.Set("Content-Language", HTMLLang(t.lang))
	}
	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", KeepLanguage(t.lang, loc))
	}
}

func (t *Writer) WriteHeader(status int) {
	if t.status != 0 {
		return
	}
	t.decide()
	t.status = status
	if !t.buffer {
		t.w.WriteHeader(status)
	}
}

func (t *Writer) Write(b []byte) (int, error) {
	if t.status == 0 {
		t.WriteHeader(http.StatusOK)
	}
	if !t.buffer {
		return t.w.Write(b)
	}
	return t.buf.Write(b)
}

// Finish translates and sends a buffered HTML response.
func (t *Writer) Finish() {
	if t.done {
		return
	}
	t.done = true
	if !t.buffer {
		return
	}
	translate := TranslateHTML
	if t.strict {
		translate = TranslateHTMLStrict
	}
	body := translate(t.lang, t.buf.Bytes())
	h := t.w.Header()
	if h.Get("Content-Length") != "" {
		h.Set("Content-Length", strconv.Itoa(len(body)))
	}
	t.w.WriteHeader(t.status)
	_, _ = t.w.Write(body)
}

// Flush sends what is buffered so far untranslated only for pass-through
// responses; a buffered HTML page is sent at Finish.
func (t *Writer) Flush() {
	if t.decided && !t.buffer {
		if f, ok := t.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

// Hijack passes through (websocket upgrades are never HTML pages).
func (t *Writer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := t.w.(http.Hijacker); ok {
		t.decided = true
		return h.Hijack()
	}
	return nil, nil, errors.New("i18n: hijack not supported")
}

// Unwrap lets http.ResponseController reach the original writer.
func (t *Writer) Unwrap() http.ResponseWriter { return t.w }
