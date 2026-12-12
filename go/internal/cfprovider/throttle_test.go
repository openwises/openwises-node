package cfprovider

import (
	"strings"
	"testing"
)

// 10502 "Too many authentication failures" follows repeated refusals of
// the credential in use: a refusal (token_invalid), whatever 4xx status
// carries it, and also on the account-token fallback path.
func TestCheckTokenAuthThrottled(t *testing.T) {
	const throttled = `{"success":false,"errors":[{"code":10502,"message":"Too many authentication failures"}],"result":null}`
	for _, status := range []int{400, 403, 429} {
		p, _ := checkProvider(t, map[string]route{
			"/user/tokens/verify":                    {status, throttled, false},
			"/accounts/" + tcAcct + "/tokens/verify": {status, throttled, false},
		})
		if c := p.CheckToken(); c.Problem != TokenInvalid || c.AlertDetail(tcNow) != "token_invalid" {
			t.Fatalf("status %d: check = %+v", status, c)
		}
	}
	p, _ := checkProvider(t, map[string]route{
		"/user/tokens/verify":                    {401, invalid, false},
		"/accounts/" + tcAcct + "/tokens/verify": {429, throttled, false},
	})
	if c := p.CheckToken(); c.Problem != TokenInvalid {
		t.Fatalf("account fallback throttled: check = %+v", c)
	}
	// A 400 "Authentication error" (10000) is a refusal too.
	p, _ = checkProvider(t, map[string]route{
		"/user/tokens/verify":                    {400, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, false},
		"/accounts/" + tcAcct + "/tokens/verify": {400, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, false},
	})
	if c := p.CheckToken(); c.Problem != TokenInvalid {
		t.Fatalf("400/10000: check = %+v", c)
	}
	// A 5xx carrying 10502 is still no verdict.
	p, _ = checkProvider(t, map[string]route{"/user/tokens/verify": {503, throttled, false}})
	if c := p.CheckToken(); c.Problem != TokenCheckUnavailable {
		t.Fatalf("503: check = %+v", c)
	}
}

func TestDescribeAlertCheckFailing(t *testing.T) {
	en, zh := DescribeAlert(TokenCheckFailing)
	if en == "" || zh == "" || en == zh {
		t.Fatalf("texts %q / %q", en, zh)
	}
	if !strings.Contains(en, "3 times in a row") || !strings.Contains(zh, "连续 3 次") {
		t.Fatalf("texts %q / %q", en, zh)
	}
}
