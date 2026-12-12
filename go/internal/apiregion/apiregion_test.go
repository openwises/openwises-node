package apiregion

import "testing"

func TestPolicy(t *testing.T) {
	p := FromEnv(func(string) string { return "" })
	for c, want := range map[string]bool{"US": true, "vn": true, "JP": true, "CN": false, "HK": false, "MO": false, "RU": false, "IR": false, "KP": false, "T1": false, "": true, "XX": true} {
		if got := p.Allowed(c); got != want {
			t.Errorf("%q: %v", c, got)
		}
	}
	q := FromEnv(func(k string) string {
		if k == "OPENWISES_API_BLOCKED_COUNTRIES" {
			return "vn, sg"
		}
		return ""
	})
	if q.Allowed("VN") || q.Allowed("SG") || !q.Allowed("US") || q.Allowed("CN") {
		t.Error("blocked list")
	}
	r := FromEnv(func(k string) string {
		if k == "OPENWISES_API_ALLOWED_COUNTRIES" {
			return "US"
		}
		return ""
	})
	if !r.Allowed("US") || r.Allowed("JP") {
		t.Error("allowed list")
	}
	if Notice(false) == "" || Notice(true) == "" || Refusal(false) == "" {
		t.Error("texts")
	}
}
