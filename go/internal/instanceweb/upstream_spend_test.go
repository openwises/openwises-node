package instanceweb

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGatewayLabelMatchesGateway(t *testing.T) {
	for in, want := range map[string]string{"lucy@example.com": "lu…@example.com", "a@x.io": "a…@x.io", "ab": "ab", "abc": "ab…"} {
		if got := gatewayLabel(in, ""); got != want {
			t.Fatalf("%s: %s", in, got)
		}
	}
	if gatewayLabel("lucy@example.com", "work") != "work" {
		t.Fatal("alias")
	}
}

func TestUpstreamSpendReport(t *testing.T) {
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	a.PlatformOrdersDir = t.TempDir()
	now := a.Now()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	usage := "time,requested_model,served_model,model,provider,provider_account,caller_key_name,caller_key_id,endpoint,status,input_tokens,output_tokens,cache_write_tokens,cache_write_5m_tokens,cache_write_1h_tokens,cache_read_tokens,reasoning_tokens,cost_usd,duration_ms,request_id,response_id,error_type\n" +
		ts(-time.Hour) + ",m,m,m,claude,lu…@example.com,k,k,/v1/messages,200,1,1,0,0,0,0,0,1.500000,1,r1,,\n" +
		ts(-4*time.Hour) + ",m,m,m,claude,lu…@example.com,k,k,/v1/messages,200,1,1,0,0,0,0,0,2.000000,1,r2,,\n" +
		ts(-6*24*time.Hour) + ",m,m,m,claude,lu…@example.com,k,k,/v1/messages,200,1,1,0,0,0,0,0,3.000000,1,r3,,\n" +
		ts(-time.Hour) + ",m,m,m,codex,lu…@example.com,k,k,/v1/responses,200,1,1,0,0,0,0,0,9.000000,1,r4,,\n" +
		ts(-time.Hour) + ",m,m,m,claude,lu…@example.com,k,k,/v1/messages,500,1,1,0,0,0,0,0,,1,r5,,\n"
	src := gwaSeats(a)
	src.usage = func() (string, error) { return usage, nil }
	acct := func(user, extra string, h5Reset time.Duration) string {
		return fmt.Sprintf(`{"agent":"claude","user":%q%s,"plan":"default_claude_max_20x","on":true,"readAt":%q,"windows":[{"name":"5 hours","used":40,"resetsAt":%q},{"name":"7 days","used":36,"resetsAt":%q}]}`,
			user, extra, now.Format(time.RFC3339), ts(h5Reset), ts(48*time.Hour))
	}
	read := func() []upstreamStateRow {
		t.Helper()
		src.at, src.usageAt = time.Time{}, time.Time{}
		if err := a.WriteUpstreamState(ctx); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(a.PlatformOrdersDir, upstreamStateName))
		if strings.Contains(string(raw), "@") || strings.Contains(string(raw), "lu…") {
			t.Fatalf("label or e-mail in the report: %s", raw)
		}
		var doc struct {
			Upstream []upstreamStateRow `json:"upstream"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			t.Fatalf("report %s", raw)
		}
		return doc.Upstream
	}
	// 5h window started 3h ago, week 5 days ago.
	accounts = "[" + acct("lucy@example.com", "", 2*time.Hour) + "]"
	r := read()[0]
	if r.SpendH5 == nil || *r.SpendH5 != 1_500_000 || r.SpendWeek == nil || *r.SpendWeek != 3_500_000 {
		t.Fatalf("spend %+v", r)
	}
	// 5h window only 10 min old: no 5h spend.
	accounts = "[" + acct("lucy@example.com", "", 4*time.Hour+50*time.Minute) + "]"
	if r := read()[0]; r.SpendH5 != nil || r.SpendWeek == nil {
		t.Fatalf("young window %+v", r)
	}
	// Two accounts with the same label: no safe match, no spend.
	accounts = "[" + acct("lucy@example.com", "", 2*time.Hour) + "," + acct("luke@example.com", "", 2*time.Hour) + "]"
	for _, r := range read() {
		if r.SpendH5 != nil || r.SpendWeek != nil {
			t.Fatalf("clash %+v", r)
		}
	}
	// An alias is the label.
	accounts = "[" + acct("lucy@example.com", `,"alias":"lu…@example.com"`, 2*time.Hour) + "," + acct("luke@example.com", `,"alias":"other"`, 2*time.Hour) + "]"
	for _, r := range read() {
		want := r.Ref == upstreamRef("claude", "lucy@example.com")
		if (r.SpendH5 != nil && *r.SpendH5 > 0) != want {
			t.Fatalf("alias %+v", r)
		}
	}
	// No usage log: no spend keys at all.
	src.usage = func() (string, error) { return "", fmt.Errorf("down") }
	accounts = "[" + acct("lucy@example.com", "", 2*time.Hour) + "]"
	if r := read()[0]; r.SpendH5 != nil || r.SpendWeek != nil {
		t.Fatalf("no log %+v", r)
	}
}
