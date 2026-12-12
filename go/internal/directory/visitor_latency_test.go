package directory

import (
	"strings"
	"testing"
)

// The latency slot starts empty inside a hidden fact (Kris 11-22: never
// "n/a" on the list); the browser probe fills in measured milliseconds
// and shows the fact when the health endpoint answers.
func TestLatencySlotStartsEmpty(t *testing.T) {
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", "")
	host := "nxx" + strings.Repeat("a", 32) + ".openwises.com"
	if out := LatencySlot(host); out != `<span class="node-latency"></span>` {
		t.Errorf("LatencySlot = %q, want an empty slot", out)
	}
	if out := latencySpan(false); !strings.HasPrefix(out, `<span class="node-lat" hidden>`) || strings.Contains(out, "n/a") {
		t.Errorf("latencySpan = %q, want a hidden fact without n/a", out)
	}
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", host)
	out := LatencySlot(host)
	if !strings.Contains(out, `data-probe-url="https://`+host+`/.well-known/openwises/health"`) ||
		!strings.HasSuffix(out, `></span>`) {
		t.Errorf("allowlisted LatencySlot = %q, want probe URL and an empty slot", out)
	}
	// -15x: the rendered fact never names a host, allowlisted or not.
	if out := latencySpan(false); strings.Contains(out, host) || strings.Contains(out, "data-probe-url") {
		t.Errorf("latencySpan names the host: %q", out)
	}
}

func TestVisitorLatencyCSP(t *testing.T) {
	base := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	out := ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", base}})
	if !strings.Contains(out[0][1], "connect-src 'self' https://*.openwises.com") {
		t.Errorf("CSP not extended with 'self' retained: %q", out[0][1])
	}
	// An existing connect-src gains the grant alongside its tokens.
	out = ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", "default-src 'self'; connect-src 'self'"}})
	if !strings.Contains(out[0][1], "connect-src 'self' https://*.openwises.com") {
		t.Errorf("CSP not merged: %q", out[0][1])
	}
	// 'none' stays fail-closed.
	none := "default-src 'self'; connect-src 'none';"
	if out = ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", none}}); out[0][1] != none {
		t.Errorf("CSP 'none' rewritten: %q", out[0][1])
	}
	// The grant is never duplicated.
	already := "default-src 'self'; connect-src https://*.openwises.com;"
	if out = ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", already}}); out[0][1] != already {
		t.Errorf("CSP with grant rewritten: %q", out[0][1])
	}
	// Unrelated headers are untouched.
	other := ApplyVisitorLatencyCSP([][2]string{{"X-Test", "1"}})
	if other[0][1] != "1" {
		t.Errorf("unrelated header rewritten: %q", other[0][1])
	}
}

// TestVisitorLatencyCSPPreservesSelf pins the R1 regression
// shipped in go-20261105i and rolled back the same evening: an
// explicit connect-src overrides the default-src 'self'
// fallback, so a helper that appends the wildcard grant without
// 'self' blocks the /network/ page's own same-origin AJAX
// (/network/like, /network/visit). Both branches of the helper
// must keep 'self' in the resulting directive.
func TestVisitorLatencyCSPPreservesSelf(t *testing.T) {
	// (a) No connect-src in the base policy: the appended
	// directive carries 'self' AND the grant, exactly.
	base := "default-src 'self'; script-src 'self'; form-action 'self'"
	out := ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", base}})
	if want := base + "; connect-src 'self' https://*.openwises.com;"; out[0][1] != want {
		t.Errorf("absent connect-src: got %q, want %q", out[0][1], want)
	}
	// (b) An existing connect-src without 'self' keeps its own
	// tokens and gains 'self' plus the grant.
	out = ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", "default-src 'self'; connect-src https://example.com"}})
	for _, want := range []string{"connect-src", "'self'", "https://example.com", "https://*.openwises.com"} {
		if !strings.Contains(out[0][1], want) {
			t.Errorf("merged connect-src missing %q: %q", want, out[0][1])
		}
	}
	// (c) Fail-closed cases stay byte-identical: 'none', a
	// duplicate connect-src, and the grant already present.
	for _, policy := range []string{
		"default-src 'self'; connect-src 'none';",
		"default-src 'self'; connect-src 'self'; connect-src https://example.com;",
		"default-src 'self'; connect-src https://*.openwises.com;",
		"default-src 'self'; connect-src 'self' https://*.openwises.com;",
	} {
		if out := ApplyVisitorLatencyCSP([][2]string{{"Content-Security-Policy", policy}}); out[0][1] != policy {
			t.Errorf("fail-closed policy rewritten: got %q, want %q", out[0][1], policy)
		}
	}
}
