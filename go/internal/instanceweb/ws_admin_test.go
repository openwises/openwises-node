package instanceweb

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminWorkspaceQuotaForm(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seatRefN("c"), now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	rows, _ := wsUsageTargets(ctx, a.Store.DB)
	uid := usrInt(rows[0]["id"])
	t.Setenv("PLATFORM_WS_QUOTA_GB", "50")
	req := httptest.NewRequest("GET", "/admin/users/1", nil)
	info := a.adminWorkspaceInfo(ctx, uid, req)
	if tip, _ := info["tip"].(string); info == nil || !strings.Contains(tip, "30") || strings.Contains(tip, "<") {
		t.Fatalf("no ? tip: %v", info)
	}
	if info["quota"] != "50 GB" || info["default"] != "50 GB" || info["override"] != "" {
		t.Fatalf("default: %v", info)
	}
	if err := a.adminSetWorkspaceQuota(ctx, uid, "2.5", "admin"); err != nil {
		t.Fatal(err)
	}
	if info = a.adminWorkspaceInfo(ctx, uid, req); info["quota"] != "2.5 GB" || info["override"] != "2.5" {
		t.Fatalf("override: %v", info)
	}
	for _, bad := range []string{"-1", "abc", "NaN", "Inf", "9999999999"} {
		if err := a.adminSetWorkspaceQuota(ctx, uid, bad, "admin"); !errors.Is(err, errQuotaForm) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if err := a.adminSetWorkspaceQuota(ctx, uid, " ", "admin"); err != nil {
		t.Fatal(err)
	}
	if info = a.adminWorkspaceInfo(ctx, uid, req); info["quota"] != "50 GB" || info["override"] != "" {
		t.Fatalf("cleared: %v", info)
	}
	// not a main-site seat: no card, no override
	if a.adminWorkspaceInfo(ctx, 999999, req) != nil || a.adminSetWorkspaceQuota(ctx, 999999, "1", "admin") == nil {
		t.Fatal("non-seat user")
	}
	if humanBytes(0) != "" || humanBytes(1536) != "1.5 KB" {
		t.Fatal("humanBytes")
	}
}
