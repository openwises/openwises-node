package instanceweb

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Golden replay for the account-flow area: testdata/golden_acct.json is
// produced by go/fixtures/generate_instanceweb_acct_golden.py from the
// real Python instance. Mail (SMTP and API), payment-provider HTTP,
// randomness and bcrypt hashing are faked identically on both sides; the
// fakes' recorded calls must equal the scenario's side_calls.

type acctGoldenFile struct {
	Hashes    map[string]string             `json:"acct_hashes"`
	MailAPI   map[string][2]json.RawMessage `json:"acct_mail_api"`
	Pay       map[string][2]json.RawMessage `json:"acct_pay"`
	Scenarios []struct {
		Name string                     `json:"name"`
		Acct map[string]json.RawMessage `json:"acct"`
	} `json:"scenarios"`
}

type acctFakes struct {
	calls    []any
	pay      map[string][2]json.RawMessage
	mail     map[string][2]json.RawMessage
	smtpFail bool
}

func (f *acctFakes) payRoundTrip(r *http.Request) (*http.Response, error) {
	rec := map[string]any{"kind": "pay", "method": r.Method, "url": r.URL.String()}
	hdrs := map[string]any{}
	for _, k := range []string{"authorization", "x-api-key", "idempotency-key", "stripe-account"} {
		if v := r.Header.Get(k); v != "" {
			hdrs[k] = v
		}
	}
	rec["headers"] = hdrs
	if r.Body != nil {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				var v any
				json.Unmarshal(body, &v)
				rec["json"] = v
			} else {
				vals, _ := url.ParseQuery(string(body))
				rec["form"] = map[string][]string(vals)
			}
		}
	}
	f.calls = append(f.calls, rec)
	status, data := 404, json.RawMessage(`{}`)
	if v, ok := f.pay[r.Method+" "+r.URL.String()]; ok {
		json.Unmarshal(v[0], &status)
		data = v[1]
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
}

type acctRT func(*http.Request) (*http.Response, error)

func (f acctRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (f *acctFakes) mailRoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	var v any
	json.Unmarshal(body, &v)
	f.calls = append(f.calls, map[string]any{"kind": "mail.api", "url": r.URL.String(), "method": r.Method,
		"timeout": int(acctMailTimeout.Seconds()), "json": v,
		"headers": map[string]any{"authorization": r.Header.Get("Authorization"), "content-type": r.Header.Get("Content-Type"),
			"user-agent": r.Header.Get("User-Agent")}})
	status, text := 404, ""
	if m, ok := f.mail[r.URL.String()]; ok {
		json.Unmarshal(m[0], &status)
		json.Unmarshal(m[1], &text)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text)), Header: http.Header{}, Request: r}, nil
}

func (f *acctFakes) smtp(_ context.Context, cfg AcctSMTPConfig, m AcctMail) error {
	var login any
	if cfg.User != "" {
		login = []any{cfg.User, cfg.Pass}
	}
	var html any
	if m.HTML != "" {
		html = m.HTML
	}
	f.calls = append(f.calls, map[string]any{"kind": "mail.smtp", "host": cfg.Host, "port": cfg.Port, "ssl": !cfg.StartTLS,
		"starttls": cfg.StartTLS, "login": login, "timeout": int(acctMailTimeout.Seconds()), "from_name": m.FromName,
		"from_addr": m.FromAddr, "to": m.To, "subject": m.Subject, "text": m.Text, "html": html})
	if f.smtpFail {
		return fmt.Errorf("boom")
	}
	return nil
}

func acctDiskListing(dir string) any {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := []any{}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		data, _ := os.ReadFile(filepath.Join(dir, n))
		info := map[string]any{"name": n, "png": bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n"))}
		if info["png"] == true && len(data) >= 24 {
			info["size"] = []any{binary.BigEndian.Uint32(data[16:]), binary.BigEndian.Uint32(data[20:])}
		}
		out = append(out, info)
	}
	return out
}

func TestAcctGoldenScenarios(t *testing.T) {
	g := loadGoldenFile(t, "golden_acct.json")
	dropSupersededScenarios(t, g, goldenSuperseded["golden_acct.json"])
	raw, err := legacybrand.ReadFixture("testdata/golden_acct.json")
	if err != nil {
		t.Fatal(err)
	}
	var file acctGoldenFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	extras := map[string]map[string]json.RawMessage{}
	for _, s := range file.Scenarios {
		extras[s.Name] = s.Acct
	}
	oldHash := HashPassword
	HashPassword = func(pw string) (string, error) {
		h, ok := file.Hashes[pw]
		if !ok {
			return "", fmt.Errorf("no golden hash for %q", pw)
		}
		return h, nil
	}
	t.Cleanup(func() { HashPassword = oldHash })

	fakes := map[*App]*acctFakes{}
	sec, _ := hex.DecodeString(g.SessionHex)
	signer := NewSigner(sec, "session")
	setup := func(t *testing.T, a *App, sc *goldenScenario) {
		ex := extras[sc.Name]
		// The slice-1 Signer compresses with Go's zlib, whose output size
		// for short payloads differs from CPython's, so the "compress when
		// shorter" choice can differ near the boundary. Both forms decode
		// to the same session; compare the Go encoding of the payload
		// Python signed.
		for i, c := range sc.SetCookies {
			m := sessionValueRE.FindStringSubmatch(c)
			if m == nil {
				continue
			}
			obj, err := signer.Loads(m[1], -1, 0)
			if err != nil {
				continue
			}
			mine, err := signer.Dumps(obj, g.T0)
			if err == nil && !strings.HasPrefix(mine, ".") {
				sc.SetCookies[i] = "apl_session=" + mine + c[len(m[0]):]
			}
		}
		f := &acctFakes{pay: map[string][2]json.RawMessage{}, mail: file.MailAPI}
		for k, v := range file.Pay {
			f.pay[k] = v
		}
		if o, ok := ex["pay_override"]; ok {
			var m map[string][2]json.RawMessage
			json.Unmarshal(o, &m)
			for k, v := range m {
				f.pay[k] = v
			}
		}
		if v, ok := ex["smtp_fail"]; ok {
			json.Unmarshal(v, &f.smtpFail)
		}
		fakes[a] = f
		a.PayTransport = acctRT(f.payRoundTrip)
		a.Mail = &AcctMailer{App: a, SMTP: f.smtp, Transport: acctRT(f.mailRoundTrip)}
		nb, nh := 0, 0
		h := AcctHooksOf(a)
		h.Background = func(fn func()) { fn() }
		h.RandBytes = func(n int) []byte { nb++; return bytes.Repeat([]byte{byte(0x40 + nb)}, n) }
		h.TokenHex = func(n int) string { nh++; return strings.Repeat(fmt.Sprintf("%02x", 0xA0+nh), n) }
		if v, ok := ex["preload_fails"]; ok {
			var n int
			json.Unmarshal(v, &n)
			for i := 0; i < n; i++ {
				a.recordFail("testclient")
			}
		}
		if v, ok := ex["disk"]; ok {
			var files map[string]string
			json.Unmarshal(v, &files)
			for rel, b64 := range files {
				data, _ := base64.StdEncoding.DecodeString(b64)
				p := filepath.Join(a.Settings.DataDir, rel)
				os.MkdirAll(filepath.Dir(p), 0o700)
				os.WriteFile(p, data, 0o600)
			}
		}
		if v, ok := ex["symlink_avatars"]; ok && string(v) == "true" {
			os.Symlink("/nonexistent-avatar-target", filepath.Join(a.Settings.DataDir, "avatars"))
		}
		if v, ok := ex["body_b64"]; ok {
			var s string
			json.Unmarshal(v, &s)
			data, _ := base64.StdEncoding.DecodeString(s)
			body := string(data)
			sc.ReqBody = &body
		}
		if v, ok := ex["big_body"]; ok {
			var spec []any
			json.Unmarshal(v, &spec)
			body := strings.Repeat(spec[0].(string), int(spec[1].(float64)))
			sc.ReqBody = &body
		}
	}
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		f := fakes[a]
		got, _ := json.Marshal(f.calls)
		want, _ := json.Marshal(sc.SideCalls)
		if len(f.calls) == 0 && len(sc.SideCalls) == 0 {
			// both empty
		} else if !jsonEquivalent(got, want) {
			t.Errorf("side calls\n got %s\nwant %s", got, want)
		}
		if v, ok := extras[sc.Name]["disk_after"]; ok {
			gotDisk, _ := json.Marshal(acctDiskListing(filepath.Join(a.Settings.DataDir, "avatars")))
			if !jsonEquivalent(gotDisk, v) {
				t.Errorf("avatar files\n got %s\nwant %s", gotDisk, v)
			}
		}
		delete(fakes, a)
	}
	t.Cleanup(func() { delete(goldenAfter, g) })
	replayGolden(t, g, setup)
}

func TestAcctGoldenHelpers(t *testing.T) {
	raw, err := legacybrand.ReadFixture("testdata/golden_acct.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Helpers struct {
			ParseAddr [][3]json.RawMessage `json:"parseaddr"`
			Zones     [][2]json.RawMessage `json:"zones"`
			Repr      [][2]string          `json:"repr"`
		} `json:"acct_helpers"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Helpers.ParseAddr) == 0 || len(file.Helpers.Zones) == 0 || len(file.Helpers.Repr) == 0 {
		t.Fatal("helper vectors missing")
	}
	for _, v := range file.Helpers.ParseAddr {
		var in string
		var pair [2]string
		var valid bool
		json.Unmarshal(v[0], &in)
		json.Unmarshal(v[1], &pair)
		json.Unmarshal(v[2], &valid)
		if n, a := acctParseAddr(in); n != pair[0] || a != pair[1] {
			t.Errorf("parseaddr(%q) = (%q, %q), want (%q, %q)", in, n, a, pair[0], pair[1])
		}
		if got := acctValidAddress(in); got != valid {
			t.Errorf("_valid_address(%q) = %v, want %v", in, got, valid)
		}
	}
	for _, v := range file.Helpers.Zones {
		var in string
		var ok bool
		json.Unmarshal(v[0], &in)
		json.Unmarshal(v[1], &ok)
		if got := acctZoneValid(in); got != ok {
			t.Errorf("ZoneInfo(%q) valid = %v, want %v", in, got, ok)
		}
	}
	for _, v := range file.Helpers.Repr {
		if got := acctPyRepr(v[0]); got != v[1] {
			t.Errorf("repr(%q) = %s, want %s", v[0], got, v[1])
		}
	}
}

func TestAcctBuildMessage(t *testing.T) {
	raw, err := acctBuildMessage(AcctMail{FromName: "Ops Team", FromAddr: "ops@example.invalid", To: "a@example.invalid",
		Subject: "验证注册申请", Text: "hello\nlink", HTML: "<p>x</p>"})
	if err != nil {
		t.Fatal(err)
	}
	msg := string(raw)
	for _, want := range []string{"From: \"Ops Team\" <ops@example.invalid>\r\n", "To: a@example.invalid\r\n",
		"Subject: =?utf-8?b?", "multipart/alternative", "text/html; charset=\"utf-8\""} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}
