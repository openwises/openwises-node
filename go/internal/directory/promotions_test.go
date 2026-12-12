package directory

import (
	"openwises/platform/internal/licensing"
	"strings"
	"testing"
)

type promotionRegistryFixture struct {
	snapshots map[string]*licensing.AuthoritySnapshot
	proofs    map[string]map[string]any
}

func (f *promotionRegistryFixture) Authority(id string) *licensing.AuthoritySnapshot {
	return f.snapshots[id]
}
func (f *promotionRegistryFixture) PublicEntry(id string) (map[string]any, error) {
	return f.proofs[id], nil
}
func promotionFixture(t *testing.T) (*fakeAccounts, *InstallerDirectory, *promotionRegistryFixture, []string) {
	t.Helper()
	fa := newFakeAccounts(t, 2_000_000_000)
	reg := &promotionRegistryFixture{map[string]*licensing.AuthoritySnapshot{}, map[string]map[string]any{}}
	dir, err := NewInstallerDirectory(fa, reg, true)
	if err != nil {
		t.Fatal(err)
	}
	dir.SetPromotionAuthority(func(instance, owner string) bool { return owner == "owner-uid" && reg.snapshots[instance] != nil })
	domains := []string{"nvn" + strings.Repeat("a", 32) + ".openwises.com", "nvn" + strings.Repeat("b", 32) + ".openwises.com", "nvn" + strings.Repeat("c", 32) + ".openwises.com"}
	for i, domain := range domains {
		id := []string{"instance-a", "instance-b", "instance-c"}[i]
		reg.snapshots[id] = &licensing.AuthoritySnapshot{Binding: licensing.Binding{InstanceID: id, OwnerID: "owner-uid", OrderID: "order", LicenseID: "license"}, Revision: 1, EntitlementEnd: fa.now + 10000, Status: "active"}
		reg.proofs[id] = map[string]any{"hostname": domain}
		if err = dir.Publish(id, domain, "test-operation", fa.now); err != nil {
			t.Fatal(err)
		}
	}
	seedHeartbeats(t, fa, nil, map[string][]int64{"instance-a": {fa.now}, "instance-b": {fa.now}, "instance-c": {fa.now}})
	if _, err = fa.db.Exec(`UPDATE partner_sites SET featured=1`); err != nil {
		t.Fatal(err)
	}
	return fa, dir, reg, domains
}
func seedPromotion(t *testing.T, fa *fakeAccounts, domain string, enabled, ordinal, start, end int64) {
	t.Helper()
	_, err := fa.db.Exec(`INSERT INTO directory_promotions VALUES(?,?,?,?,?,?,1,?)`, domain, "owner-uid", enabled, ordinal, start, end, fa.now)
	if err != nil {
		t.Fatal(err)
	}
}
func TestPromotionSchedulesOverrideLegacyWithoutChangingPublicListings(t *testing.T) {
	fa, dir, _, domains := promotionFixture(t)
	seedPromotion(t, fa, domains[0], 1, 8, fa.now-1, fa.now+100)
	seedPromotion(t, fa, domains[1], 1, 2, fa.now-1, fa.now+100)
	rows, err := dir.Public()
	if err != nil || len(rows) != 3 {
		t.Fatal("ordinary listings changed")
	}
	if !rows[0].Promoted || !rows[1].Promoted || rows[2].Promoted || rows[2].Featured != 1 {
		t.Fatal("explicit promotions or legacy editorial selection misclassified")
	}
	for _, lang := range []string{"zh", "en"} {
		body, err := dir.Render(lang, RenderOpts{})
		if err != nil {
			t.Fatal(err)
		}
		start := strings.Index(body, `id="featured-track"`)
		end := strings.Index(body[start:], `<form class="directory-search"`)
		strip := body[start : start+end]
		if !(strings.Index(strip, domains[1]) < strings.Index(strip, domains[0]) && strings.Index(strip, domains[0]) < strings.Index(strip, domains[2])) {
			t.Fatal("promotion order does not use ordinal before legacy editorial selection")
		}
		label := "推广"
		if lang == "en" {
			label = "Promoted"
		}
		if !strings.Contains(strip, label) || !strings.Contains(strip, `data-promotion-seconds="60"`) || strings.Contains(body, "官方认证") {
			t.Fatal("promotion label or bounded expiry missing")
		}
	}
	fa.now += 100
	rows, err = dir.Public()
	if err != nil || len(rows) != 3 {
		t.Fatal("expiry removed legitimate ordinary listings")
	}
	if rows[0].Featured != 0 || rows[0].Promoted || rows[1].Featured != 0 || rows[2].Featured != 1 {
		t.Fatal("expired promotion fell back to old featured flag")
	}
}
func TestPromotionEligibilityIsCurrentAuthorityConsentAndHeartbeat(t *testing.T) {
	for _, kind := range []string{"future", "offline", "future-heartbeat", "disabled", "consent", "license", "owner", "proof", "link"} {
		t.Run(kind, func(t *testing.T) {
			fa, dir, reg, domains := promotionFixture(t)
			seedPromotion(t, fa, domains[0], 1, 0, fa.now-1, fa.now+100)
			switch kind {
			case "future":
				_, _ = fa.db.Exec(`UPDATE directory_promotions SET starts_at=?,ends_at=? WHERE domain=?`, fa.now+1, fa.now+200, domains[0])
			case "offline":
				_, _ = fa.db.Exec(`UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='instance-a'`, fa.now-NodeOnlineWindow-1)
			case "future-heartbeat":
				_, _ = fa.db.Exec(`UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='instance-a'`, fa.now+1)
			case "disabled":
				_, _ = fa.db.Exec(`UPDATE directory_promotions SET enabled=0 WHERE domain=?`, domains[0])
			case "consent":
				_, _ = fa.db.Exec(`UPDATE partner_sites SET enabled=0 WHERE domain=?`, domains[0])
			case "license":
				reg.snapshots["instance-a"].Status = "revoked"
			case "owner":
				_, _ = fa.db.Exec(`UPDATE directory_promotions SET owner_id='different' WHERE domain=?`, domains[0])
			case "proof":
				reg.proofs["instance-a"] = nil
			case "link":
				_, _ = fa.db.Exec(`DELETE FROM instance_directory_links WHERE instance_id='instance-a'`)
			}
			rows, err := dir.Public()
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.Domain == domains[0] && (row.Promoted || row.Featured != 0) {
					t.Fatalf("%s bypassed current promotion eligibility", kind)
				}
			}
		})
	}
}
func TestPromotionPlainDirectoryCannotGrantAuthorityFromStoredFlags(t *testing.T) {
	fa := newFakeAccounts(t, 2_000_000_000)
	dir, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err = dir.Deployed("site", "owner-uid", "legacy.example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	seedHeartbeats(t, fa, map[string]string{"instance": "site"}, map[string][]int64{"instance": {fa.now}})
	seedPromotion(t, fa, "legacy.example.com", 1, 0, fa.now-1, fa.now+100)
	rows, err := dir.Public()
	if err != nil || len(rows) != 1 || rows[0].Promoted || rows[0].Featured != 0 || dir.PromotionAllowed("legacy.example.com", "owner-uid") {
		t.Fatal("plain metadata created node authority")
	}
}
func TestPromotionRenderAddsLocalMeasuredLatencyOrdering(t *testing.T) {
	_, dir, _, _ := promotionFixture(t)
	for _, lang := range []string{"zh", "en"} {
		body, err := dir.Render(lang, RenderOpts{})
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"data-node-sort", "data-latency-groups", "data-latency-results", "data-latency-refresh"} {
			if !strings.Contains(body, marker) {
				t.Fatalf("%s missing %s", lang, marker)
			}
		}
		if strings.Contains(body, "Bandwidth") || strings.Contains(body, "带宽排序") {
			t.Fatal("latency was mislabeled as bandwidth")
		}
	}
}

func TestPromotionRequiresCompositionGateAndCurrentOwner(t *testing.T) {
	for _, kind := range []string{"missing-gate", "denied-credentials", "disabled-owner"} {
		t.Run(kind, func(t *testing.T) {
			fa, dir, _, domains := promotionFixture(t)
			seedPromotion(t, fa, domains[0], 1, 0, fa.now-1, fa.now+100)
			switch kind {
			case "missing-gate":
				dir.SetPromotionAuthority(nil)
			case "denied-credentials":
				dir.SetPromotionAuthority(func(string, string) bool { return false })
			case "disabled-owner":
				delete(fa.owners, "owner-uid")
			}
			if dir.PromotionAllowed(domains[0], "owner-uid") {
				t.Fatal("missing current owner/credential gate allowed promotion")
			}
			rows, err := dir.Public()
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.Domain == domains[0] && row.Promoted {
					t.Fatal("invalid current owner/credential state promoted")
				}
			}
		})
	}
}

func TestPromotionDisplayLeaseIsBoundedByScheduleAndFreshPage(t *testing.T) {
	for _, duration := range []int64{5, 100, 100000} {
		fa, dir, _, domains := promotionFixture(t)
		seedPromotion(t, fa, domains[0], 1, 0, fa.now-1, fa.now+duration)
		rows, err := dir.Public()
		if err != nil {
			t.Fatal(err)
		}
		expected := duration
		if expected > PromotionDisplayLease {
			expected = PromotionDisplayLease
		}
		if !rows[0].Promoted || rows[0].PromotionValidFor != expected {
			t.Fatal("promotion display lease exceeds current page/schedule bound")
		}
	}
}
