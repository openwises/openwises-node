package liveentry

import (
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/cfprovider"
)

// 2026-11-24..27: the rejected token was throttled with 10502 and every
// pass read as "no verdict", so no alert ever opened. 10502 is now a
// refusal: the first pass opens token_invalid and mails the admin.
func TestCloudflareTokenPassThrottledIsInvalid(t *testing.T) {
	fake := &cfModeTransport{mode: "ok"}
	asm := cfAssembly(t, fake)
	box := &mailBox{}
	now := time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC)
	fake.set("throttled", "")
	res, err := asm.CloudflareTokenPass(now, box.mail())
	if err != nil || res.Unavailable || res.Detail != "token_invalid" || len(box.sent) != 1 {
		t.Fatalf("throttled pass = %+v, %v, mails %d", res, err, len(box.sent))
	}
	alerts := cfAlertRows(t, asm)
	if len(alerts) != 1 || alerts[0].Key != CFScopeAlertKey || alerts[0].Detail != "token_invalid" {
		t.Fatalf("alerts = %+v", alerts)
	}
	html := adminpages.RenderRuntimeAlerts("zh", alerts)
	if !strings.Contains(html, "Cloudflare 拒绝当前 API 令牌") || !strings.Contains(html, "Too many authentication failures") {
		t.Fatalf("admin block = %s", html)
	}
	for _, m := range box.sent {
		if strings.Contains(m.body, strings.Repeat("T", 20)) {
			t.Fatal("mail carries the credential")
		}
	}
	fake.set("ok", "")
	if res, _ := asm.CloudflareTokenPass(now.Add(time.Hour), box.mail()); !res.Cleared || len(cfAlertRows(t, asm)) != 0 {
		t.Fatalf("recovered pass = %+v", res)
	}
}

// Three consecutive passes without a verdict open check_failing (once,
// mailed once); a passing check clears it and resets the streak.
func TestCloudflareTokenPassUnavailableStreak(t *testing.T) {
	fake := &cfModeTransport{mode: "ok"}
	asm := cfAssembly(t, fake)
	box := &mailBox{}
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	fake.set("down", "")
	for i := 1; i <= 2; i++ {
		res, err := asm.CloudflareTokenPass(now.Add(time.Duration(i)*time.Hour), box.mail())
		if err != nil || !res.Unavailable || res.Streak != int64(i) || res.Detail != "" || len(cfAlertRows(t, asm)) != 0 {
			t.Fatalf("pass %d = %+v, %v", i, res, err)
		}
	}
	res, err := asm.CloudflareTokenPass(now.Add(3*time.Hour), box.mail())
	if err != nil || res.Streak != 3 || res.Detail != cfprovider.TokenCheckFailing || len(box.sent) != 1 {
		t.Fatalf("third pass = %+v, %v, mails %d", res, err, len(box.sent))
	}
	alerts := cfAlertRows(t, asm)
	if len(alerts) != 1 || alerts[0].Detail != cfprovider.TokenCheckFailing {
		t.Fatalf("alerts = %+v", alerts)
	}
	if en := adminpages.AlertText("en", alerts[0]); !strings.Contains(en, "no answer 3 times in a row") {
		t.Fatalf("en text = %s", en)
	}
	if zh := adminpages.AlertText("zh", alerts[0]); !strings.Contains(zh, "连续 3 次没有结果") {
		t.Fatalf("zh text = %s", zh)
	}
	// A fourth no-verdict pass changes nothing and sends nothing.
	if res, _ := asm.CloudflareTokenPass(now.Add(4*time.Hour), box.mail()); res.Detail != cfprovider.TokenCheckFailing || len(box.sent) != 1 {
		t.Fatalf("fourth pass = %+v, mails %d", res, len(box.sent))
	}
	fake.set("ok", "")
	if res, _ := asm.CloudflareTokenPass(now.Add(5*time.Hour), box.mail()); !res.Cleared || len(cfAlertRows(t, asm)) != 0 {
		t.Fatalf("passing check = %+v", res)
	}
	// The streak restarts from zero.
	fake.set("down", "")
	if res, _ := asm.CloudflareTokenPass(now.Add(6*time.Hour), box.mail()); res.Streak != 1 || res.Detail != "" {
		t.Fatalf("after recovery = %+v", res)
	}
}

// A precise verdict alert stays open through no-verdict passes; it is
// never replaced by check_failing.
func TestCloudflareTokenPassStreakKeepsVerdict(t *testing.T) {
	fake := &cfModeTransport{mode: "invalid"}
	asm := cfAssembly(t, fake)
	box := &mailBox{}
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	if res, _ := asm.CloudflareTokenPass(now, box.mail()); res.Detail != "token_invalid" {
		t.Fatalf("invalid pass = %+v", res)
	}
	fake.set("down", "")
	for i := 1; i <= 4; i++ {
		if res, _ := asm.CloudflareTokenPass(now.Add(time.Duration(i)*time.Hour), box.mail()); res.Detail != "token_invalid" {
			t.Fatalf("pass %d = %+v", i, res)
		}
	}
	if a := cfAlertRows(t, asm); len(a) != 1 || a[0].Detail != "token_invalid" || len(box.sent) != 1 {
		t.Fatalf("alerts = %+v, mails %d", a, len(box.sent))
	}
}
