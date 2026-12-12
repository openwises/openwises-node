package liveentry

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/portal"
)

// cfModeTransport is a switchable fake Cloudflare API (no real call):
// mode selects the token state the runtime check sees; startupFail
// makes the startup VerifyScope reads fail.
type cfModeTransport struct {
	mu          sync.Mutex
	mode        string
	expires     string
	startupFail bool
}

func (f *cfModeTransport) set(mode, expires string) {
	f.mu.Lock()
	f.mode, f.expires = mode, expires
	f.mu.Unlock()
}

func (f *cfModeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	mode, expires, startupFail := f.mode, f.expires, f.startupFail
	f.mu.Unlock()
	if mode == "down" {
		return nil, errors.New("network unreachable")
	}
	path := strings.TrimPrefix(req.URL.Path, "/client/v4")
	if mode == "throttled" {
		// 11-24..27: an account token is refused at /user/tokens/verify
		// (as always) and then throttled with 10502 at the account path.
		status, body := 429, `{"success":false,"errors":[{"code":10502,"message":"Too many authentication failures"}],"result":null}`
		if path == "/user/tokens/verify" {
			status, body = 401, `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"result":null}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}
	const ok = `{"success":true,"errors":[],"result":[]}`
	const invalid = `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"result":null}`
	const denied = `{"success":false,"errors":[{"code":9109}],"result":null}`
	id := strings.Repeat("c", 32)
	status, body := 200, ok
	switch {
	case strings.HasSuffix(path, "/tokens/verify"):
		if mode == "invalid" {
			status, body = 401, invalid
		} else {
			exp := ""
			if expires != "" {
				exp = `,"expires_on":"` + expires + `"`
			}
			body = `{"success":true,"errors":[],"result":{"id":"` + id + `","status":"active"` + exp + `}}`
		}
	case strings.HasSuffix(path, "/tokens/"+id):
		if mode == "nossl" {
			status, body = 403, denied
		} else {
			body = `{"success":true,"errors":[],"result":{"id":"` + id + `","status":"active","policies":[` +
				`{"id":"p","effect":"allow","resources":{"com.cloudflare.api.account.` + strings.Repeat("a", 32) + `":"*"},"permission_groups":[{"name":"Cloudflare Tunnel Write"}]},` +
				`{"id":"q","effect":"allow","resources":{"com.cloudflare.api.account.zone.` + strings.Repeat("b", 32) + `":"*"},"permission_groups":[{"name":"DNS Write"},{"name":"SSL and Certificates Write"},{"name":"Zone Read"}]}]}}`
		}
	case strings.HasSuffix(path, "/ssl/certificate_packs"):
		if mode == "nossl" {
			status, body = 403, denied
		}
	case strings.HasSuffix(path, "/cfd_tunnel") || strings.HasSuffix(path, "/dns_records"):
		if startupFail || mode == "invalid" {
			status, body = 403, denied
		}
	case strings.HasPrefix(path, "/zones/"):
		body = `{"success":true,"errors":[],"result":{"id":"x"}}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

type sentMail struct{ to, subject, body string }

type mailBox struct{ sent []sentMail }

func (m *mailBox) mail() CFMail {
	return CFMail{Ready: true, AdminURL: "https://dash.openwises.com/admin/node-alerts",
		Send: func(to, subject, body string) error {
			m.sent = append(m.sent, sentMail{to, subject, body})
			return nil
		}}
}

func cfAssembly(t *testing.T, fake *cfModeTransport) *Assembly {
	t.Helper()
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accounts.Close() })
	asm, err := BuildCustomerAssembly(accounts, writeCFRuntime(t), true, Options{
		HubEnabled: true, VerifyTokenScope: true, CFTransport: fake,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range [][]any{
		{"u-admin", "ops@example.com", "admin", 0},
		{"u-off", "old-admin@example.com", "admin", 1},
		{"u-user", "user@example.com", "user", 0},
	} {
		if _, err := accounts.DB().Exec(`INSERT INTO accounts(id,email,role,disabled) VALUES(?,?,?,?)`, row...); err != nil {
			t.Fatal(err)
		}
	}
	return asm
}

func cfAlertRows(t *testing.T, asm *Assembly) []adminpages.BusinessAlert {
	t.Helper()
	return adminpages.ActiveAlerts(asm.Accounts.DB())
}

// The 11-03..11-11 incident: the token turns invalid after a healthy
// start. The runtime check opens the persistent alert (shown through
// the same ActiveAlerts reader the admin pages use) and mails the
// admin once; repeated failures neither add rows nor re-mail within
// 24 h; a reminder follows after 24 h; a passing check clears the
// alert, sends one recovery mail and leaves other alerts alone.
func TestCloudflareTokenPassInvalidThenRecovery(t *testing.T) {
	fake := &cfModeTransport{mode: "ok"}
	asm := cfAssembly(t, fake)
	if !asm.Hub.ScopeOK || !asm.Hub.Scheduler.Enabled {
		t.Fatal("healthy start expected")
	}
	setRuntimeAlert(asm.Accounts.DB(), "other_alert", "fixture", 1)
	box := &mailBox{}
	now := time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC)

	res, err := asm.CloudflareTokenPass(now, box.mail())
	if err != nil || res.Detail != "" || len(box.sent) != 0 {
		t.Fatalf("healthy pass = %+v, %v, mails %d", res, err, len(box.sent))
	}

	fake.set("invalid", "")
	res, err = asm.CloudflareTokenPass(now.Add(time.Hour), box.mail())
	if err != nil || res.Detail != "token_invalid" || res.Mailed != 1 {
		t.Fatalf("invalid pass = %+v, %v", res, err)
	}
	alerts := cfAlertRows(t, asm)
	if len(alerts) != 2 || alerts[0].Key != CFScopeAlertKey || alerts[0].Detail != "token_invalid" || alerts[1].Key != "other_alert" {
		t.Fatalf("alerts = %+v", alerts)
	}
	if len(box.sent) != 1 || box.sent[0].to != "ops@example.com" || !strings.Contains(box.sent[0].body, "Invalid API Token") ||
		!strings.Contains(box.sent[0].body, "/admin/node-alerts") || strings.Contains(box.sent[0].body, strings.Repeat("T", 40)) {
		t.Fatalf("mail = %+v", box.sent)
	}
	text := adminpages.AlertText("en", alerts[0])
	if !strings.Contains(text, "rejects the configured API token") {
		t.Fatalf("admin text = %q", text)
	}

	for i := 2; i < 6; i++ {
		res, err = asm.CloudflareTokenPass(now.Add(time.Duration(i)*time.Hour), box.mail())
		if err != nil || res.Detail != "token_invalid" || res.Mailed != 0 {
			t.Fatalf("repeat pass %d = %+v, %v", i, res, err)
		}
	}
	if n := len(cfAlertRows(t, asm)); n != 2 || len(box.sent) != 1 {
		t.Fatalf("repeat failures: %d alerts, %d mails", n, len(box.sent))
	}
	res, _ = asm.CloudflareTokenPass(now.Add(26*time.Hour), box.mail())
	if res.Mailed != 1 || len(box.sent) != 2 {
		t.Fatalf("24 h reminder: %+v, mails %d", res, len(box.sent))
	}

	// Cloudflare unreachable: no verdict, nothing changes.
	fake.set("down", "")
	res, err = asm.CloudflareTokenPass(now.Add(27*time.Hour), box.mail())
	if err != nil || !res.Unavailable || res.Detail != "token_invalid" || len(cfAlertRows(t, asm)) != 2 {
		t.Fatalf("unavailable pass = %+v, %v", res, err)
	}

	fake.set("ok", "")
	res, err = asm.CloudflareTokenPass(now.Add(28*time.Hour), box.mail())
	if err != nil || res.Detail != "" || !res.Cleared || res.Mailed != 1 {
		t.Fatalf("recovery pass = %+v, %v", res, err)
	}
	alerts = cfAlertRows(t, asm)
	if len(alerts) != 1 || alerts[0].Key != "other_alert" {
		t.Fatalf("after recovery alerts = %+v", alerts)
	}
	if !strings.Contains(box.sent[2].subject, "passes again") {
		t.Fatalf("recovery mail = %+v", box.sent[2])
	}
	res, _ = asm.CloudflareTokenPass(now.Add(29*time.Hour), box.mail())
	if res.Cleared || res.Mailed != 0 || len(box.sent) != 3 {
		t.Fatalf("second healthy pass = %+v, mails %d", res, len(box.sent))
	}
}

// A missing permission (proved by the read-only probes) opens
// permission_missing with the permission named; fixing it clears.
func TestCloudflareTokenPassMissingPermission(t *testing.T) {
	fake := &cfModeTransport{mode: "ok"}
	asm := cfAssembly(t, fake)
	box := &mailBox{}
	now := time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC)
	fake.set("nossl", "")
	res, err := asm.CloudflareTokenPass(now, box.mail())
	if err != nil || res.Detail != "permission_missing:ssl_edit" || len(box.sent) != 1 {
		t.Fatalf("pass = %+v, %v", res, err)
	}
	text := adminpages.AlertText("zh", cfAlertRows(t, asm)[0])
	if !strings.Contains(text, "Zone · SSL and Certificates · Edit") {
		t.Fatalf("admin text = %q", text)
	}
	fake.set("ok", "")
	if res, _ := asm.CloudflareTokenPass(now.Add(time.Hour), box.mail()); !res.Cleared || len(cfAlertRows(t, asm)) != 0 {
		t.Fatalf("recovery = %+v", res)
	}
}

// 14 days before expires_on the alert opens as token_expiring (the
// scheduler keeps running); a renewed token clears it.
func TestCloudflareTokenPassExpiringSoon(t *testing.T) {
	fake := &cfModeTransport{mode: "ok"}
	asm := cfAssembly(t, fake)
	box := &mailBox{}
	now := time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC)
	// Pin the provider clock too: it compares expires_on with its own Now
	// (the wall clock turned this test red after 11-24).
	asm.Hub.Provider.Now = func() time.Time { return now }
	fake.set("ok", "2026-11-24T00:00:00Z")
	res, err := asm.CloudflareTokenPass(now, box.mail())
	if err != nil || res.Detail != "token_expiring;expires=2026-11-24" || len(box.sent) != 1 {
		t.Fatalf("pass = %+v, %v", res, err)
	}
	if !asm.Hub.Scheduler.Enabled {
		t.Fatal("an expiring token must not stop the scheduler")
	}
	if !strings.Contains(box.sent[0].body, "2026-11-24") {
		t.Fatalf("mail lacks the expiry date: %s", box.sent[0].body)
	}
	// Past expiry it becomes token_expired (a new detail: mailed again).
	later := time.Date(2026, 11, 24, 1, 0, 0, 0, time.UTC)
	asm.Hub.Provider.Now = func() time.Time { return later }
	res, _ = asm.CloudflareTokenPass(later, box.mail())
	if res.Detail != "token_expired;expires=2026-11-24" || len(box.sent) != 2 {
		t.Fatalf("expired pass = %+v, mails %d", res, len(box.sent))
	}
	fake.set("ok", "2027-11-24T00:00:00Z")
	renewedAt := time.Date(2026, 11, 24, 2, 0, 0, 0, time.UTC)
	asm.Hub.Provider.Now = func() time.Time { return renewedAt }
	if res, _ := asm.CloudflareTokenPass(renewedAt, box.mail()); !res.Cleared {
		t.Fatalf("renewed = %+v", res)
	}
}

// A process that started with a failing token keeps its scheduler
// disabled, so a later passing check must not hide that: the alert
// becomes restart_required instead of clearing.
func TestCloudflareTokenPassRestartRequired(t *testing.T) {
	fake := &cfModeTransport{mode: "ok", startupFail: true}
	asm := cfAssembly(t, fake)
	if asm.Hub.ScopeOK || asm.Hub.Scheduler.Enabled {
		t.Fatal("startup scope failure expected")
	}
	if a := cfAlertRows(t, asm); len(a) != 1 || a[0].Detail != "token_scope_mismatch" {
		t.Fatalf("startup alert = %+v", a)
	}
	fake.mu.Lock()
	fake.startupFail = false
	fake.mu.Unlock()
	res, err := asm.CloudflareTokenPass(time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC), (&mailBox{}).mail())
	if err != nil || res.Detail != "restart_required" || res.Cleared {
		t.Fatalf("pass = %+v, %v", res, err)
	}
	if a := cfAlertRows(t, asm); len(a) != 1 || a[0].Detail != "restart_required" {
		t.Fatalf("alert = %+v", a)
	}
}

// Without configured mail nothing is sent or recorded, but the alert
// is still persisted; a failing mailer is retried at most 3 times.
func TestCloudflareTokenPassMailFailures(t *testing.T) {
	fake := &cfModeTransport{mode: "invalid"}
	asm := cfAssembly(t, fake)
	now := time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC)
	res, err := asm.CloudflareTokenPass(now, CFMail{})
	if err != nil || res.Detail == "" || res.Mailed != 0 {
		t.Fatalf("no-mail pass = %+v, %v", res, err)
	}
	tries := 0
	failing := CFMail{Ready: true, Send: func(string, string, string) error { tries++; return errors.New("smtp down") }}
	for i := 1; i <= 6; i++ {
		if _, err := asm.CloudflareTokenPass(now.Add(time.Duration(i)*time.Hour), failing); err != nil {
			t.Fatal(err)
		}
	}
	if tries != 3 {
		t.Fatalf("send attempts = %d, want 3", tries)
	}
	// Extra recipients are added and de-duplicated with the admins.
	box := &mailBox{}
	m := box.mail()
	m.Extra = []string{"OPS@example.com", "alerts@example.com", "bad address"}
	if _, err := asm.CloudflareTokenPass(now.Add(40*time.Hour), m); err != nil {
		t.Fatal(err)
	}
	if len(box.sent) != 2 || box.sent[0].to != "ops@example.com" || box.sent[1].to != "alerts@example.com" {
		t.Fatalf("recipients = %+v", box.sent)
	}
}

// Without a credential file there is no provider and no check.
func TestCloudflareTokenPassNoProvider(t *testing.T) {
	var asm *Assembly
	if res, err := asm.CloudflareTokenPass(time.Now(), CFMail{}); err != nil || res.Checked {
		t.Fatalf("nil assembly = %+v, %v", res, err)
	}
}
