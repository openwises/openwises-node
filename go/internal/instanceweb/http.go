package instanceweb

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Response plumbing that reproduces Starlette's wire format where the
// golden replay compares it: Set-Cookie attribute order and spelling
// (http.cookies.Morsel sorts attributes: expires, HttpOnly, Max-Age, Path,
// SameSite, Secure), RedirectResponse location quoting, and the
// PlainText/HTML/JSON content types.

// response is a buffered handler result; middleware edits it before it is
// written (FastAPI middlewares see the whole response, too).
type response struct {
	status  int
	header  http.Header
	cookies []string
	body    []byte
}

func newResponse(status int) *response {
	return &response{status: status, header: http.Header{}}
}

func (r *response) write(w http.ResponseWriter, head bool) {
	h := w.Header()
	for k, vs := range r.header {
		h[k] = vs
	}
	for _, c := range r.cookies {
		h.Add("Set-Cookie", c)
	}
	h.Set("Content-Length", strconv.Itoa(len(r.body)))
	w.WriteHeader(r.status)
	if !head {
		w.Write(r.body)
	}
}

func htmlResponse(body string) *response {
	r := newResponse(200)
	r.header.Set("Content-Type", "text/html; charset=utf-8")
	r.body = []byte(body)
	return r
}

func textResponse(status int, body string) *response {
	r := newResponse(status)
	r.header.Set("Content-Type", "text/plain; charset=utf-8")
	r.body = []byte(body)
	return r
}

// jsonResponse mirrors JSONResponse (json.dumps ensure_ascii=False,
// separators (",", ":")).
func jsonResponse(status int, v any) *response {
	r := newResponse(status)
	r.header.Set("Content-Type", "application/json")
	b, err := pyJSON(v, false)
	if err != nil {
		b, _ = json.Marshal(v)
	}
	r.body = b
	return r
}

// redirectResponse mirrors RedirectResponse(url, 303).
func redirectResponse(url string, status int) *response {
	r := newResponse(status)
	r.header.Set("Location", starletteQuote(url))
	return r
}

// starletteQuote mirrors quote(url, safe=":/%#?=@[]!$&'()*+,;").
func starletteQuote(s string) string {
	const safe = ":/%#?=@[]!$&'()*+,;"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '.' || c == '-' || c == '~' || strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type cookieOpts struct {
	maxAge   *int
	expires  *time.Time
	path     string
	httpOnly bool
	secure   bool
	sameSite string
}

// morselValue mirrors http.cookies quoting: values made only of legal
// cookie characters are emitted bare, anything else (including "") is
// double-quoted with \-escapes.
func morselValue(v string) string {
	const legal = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~:"
	ok := v != ""
	for i := 0; ok && i < len(v); i++ {
		if strings.IndexByte(legal, v[i]) < 0 {
			ok = false
		}
	}
	if ok {
		return v
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range []byte(v) {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteByte(r)
		case r < 32 || r >= 127 || r == ',' || r == ';':
			fmt.Fprintf(&b, "\\%03o", r)
		default:
			b.WriteByte(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// setCookie mirrors Response.set_cookie.
func (r *response) setCookie(name, value string, o cookieOpts) {
	parts := []string{name + "=" + morselValue(value)}
	if o.expires != nil {
		parts = append(parts, "expires="+o.expires.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	}
	if o.httpOnly {
		parts = append(parts, "HttpOnly")
	}
	if o.maxAge != nil {
		parts = append(parts, "Max-Age="+strconv.Itoa(*o.maxAge))
	}
	path := o.path
	if path == "" {
		path = "/"
	}
	parts = append(parts, "Path="+path)
	if o.sameSite != "" {
		parts = append(parts, "SameSite="+o.sameSite)
	}
	if o.secure {
		parts = append(parts, "Secure")
	}
	r.cookies = append(r.cookies, strings.Join(parts, "; "))
}

// deleteCookie mirrors Response.delete_cookie (max_age=0, expires=0 i.e.
// "now").
func (r *response) deleteCookie(name string, now time.Time, o cookieOpts) {
	zero := 0
	o.maxAge, o.expires = &zero, &now
	if o.sameSite == "" {
		o.sameSite = "lax"
	}
	r.setCookie(name, "", o)
}

func intp(n int) *int { return &n }
