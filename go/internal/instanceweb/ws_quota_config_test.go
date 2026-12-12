package instanceweb

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// go-centre-94 nodeadmin.ws_quota: the centre's overrides arrive in the
// node-config document and are applied (null = node default); a bad entry
// rejects the whole document; refs without a seat here are skipped.
func TestApplyNodeConfigWSQuotas(t *testing.T) {
	a, _ := marketApp(t)
	t.Setenv("PLATFORM_MODPROXY_PRICES", filepath.Join(t.TempDir(), "prices", "modproxy-prices.json"))
	ctx := context.Background()
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seatRefN("c"), a.nowUnix()+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	rows, _ := wsUsageTargets(ctx, a.Store.DB)
	ref := pyStr(rows[0]["buyer_ref"])
	other := "cb_" + strings.Repeat("9", 24)
	t.Setenv("PLATFORM_WS_QUOTA_GB", "")
	with := func(rev int64, q string) string {
		return strings.Replace(nodeDoc(rev, ""), `"center":`, `"ws_quotas":`+q+`,"center":`, 1)
	}
	writeNodeDoc(t, a, with(1, `[{"buyer_ref":"`+ref+`","quota_bytes":5000},{"buyer_ref":"`+other+`","quota_bytes":1}]`))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	if q := a.workspaceQuota(ctx, ref); q != 5000 {
		t.Fatalf("quota %d", q)
	}
	for i, bad := range []string{`[{"buyer_ref":"x","quota_bytes":1}]`, `[{"buyer_ref":"` + ref + `","quota_bytes":-5}]`,
		`[{"buyer_ref":"` + ref + `","quota_bytes":1},{"buyer_ref":"` + ref + `","quota_bytes":2}]`} {
		writeNodeDoc(t, a, with(int64(2+i), bad))
		if applied, err := a.ApplyNodeConfig(ctx); err == nil || applied {
			t.Fatalf("bad %d applied", i)
		}
	}
	if q := a.workspaceQuota(ctx, ref); q != 5000 {
		t.Fatalf("bad doc changed quota: %d", q)
	}
	writeNodeDoc(t, a, with(9, `[{"buyer_ref":"`+ref+`","quota_bytes":null}]`))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied || a.workspaceQuota(ctx, ref) != 0 {
		t.Fatalf("reset: %v %v %d", applied, err, a.workspaceQuota(ctx, ref))
	}
}
