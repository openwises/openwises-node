package instanceweb

// The centre sends the official long-context tiers (Codex / OpenAI above
// 272K prompt tokens, Haiku 5.5 above 100K) in the node price file; the
// node accepts them and its meter prices the tier.

import (
	"encoding/json"
	"testing"

	"openwises/platform/internal/metering"
)

func TestNodePriceFileLongTier(t *testing.T) {
	doc := `{"models":{"gpt-6.1-sol":{"input":"2","output":"10","cache_read":"0.1","long_above":"272000","long_input":"4","long_output":"15","long_cache_read":"0.2"}},"prefixes":{}}`
	out, err := nodePriceFile(json.RawMessage(doc))
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := metering.ParsePrices(out)
	if err != nil {
		t.Fatalf("meter refuses the node file: %v (%s)", err, out)
	}
	p, ok := tbl.Lookup("gpt-6.1-sol")
	if !ok || p.LongAbove != 272_000 || p.LongInput != 4_000_000 || p.LongOutput != 15_000_000 || p.LongCacheRead != 200_000 {
		t.Fatalf("tier: %+v", p)
	}
	for name, bad := range map[string]string{
		"tier without threshold": `{"models":{"m":{"input":"1","output":"1","long_input":"2","long_output":"2"}}}`,
		"threshold not whole":    `{"models":{"m":{"input":"1","output":"1","long_above":"1.5","long_input":"2","long_output":"2"}}}`,
		"threshold zero":         `{"models":{"m":{"input":"1","output":"1","long_above":"0","long_input":"2","long_output":"2"}}}`,
		"missing long_output":    `{"models":{"m":{"input":"1","output":"1","long_above":"100","long_input":"2"}}}`,
		"bad long rate":          `{"models":{"m":{"input":"1","output":"1","long_above":"100","long_input":"-2","long_output":"2"}}}`,
	} {
		if _, err := nodePriceFile(json.RawMessage(bad)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
