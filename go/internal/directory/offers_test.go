package directory

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/instanceoffers"
)

type offersExec struct{ fa *fakeAccounts }

func (e offersExec) Exec(q string, args ...any) (int64, error) {
	r, err := e.fa.DB().Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func seedOffers(t *testing.T, fa *fakeAccounts, instance string, at int64, offers ...instanceoffers.Offer) {
	t.Helper()
	for _, s := range instanceoffers.Schema {
		if _, err := fa.DB().Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if offers == nil {
		offers = []instanceoffers.Offer{}
	}
	rep := &instanceoffers.Report{InstanceID: instance, Offers: offers}
	if err := instanceoffers.Save(offersExec{fa}, rep, "owner-uid", "dev", at); err != nil {
		t.Fatal(err)
	}
}

func pilotOffer(id, seats, price int64, zh, en string, enabled bool) instanceoffers.Offer {
	return instanceoffers.Offer{ID: id, PlanID: id, Name: en, NameZh: zh, NameEn: en, AICategory: "Claude · Codex",
		Seats: seats, PriceMinor: price, Currency: "USD", Period: "month", Enabled: enabled}
}

// offersDirectory: an online Hanoi-like node reporting the pilot's
// three plans (+ one disabled), an offline node with a stale report.
func offersDirectory(t *testing.T) (*Directory, *fakeAccounts) {
	t.Helper()
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	now := fa.Now()
	city, cityEn := "河内", "Hanoi"
	for _, n := range []struct{ site, domain string }{{"site-vn", "NodeVN.Example.com"}, {"site-jp", "NodeJP.Example.com"}} {
		if err := d.Deployed(n.site, "owner-uid", n.domain, map[string]string{"site-vn": "VN", "site-jp": "JP"}[n.site]); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.UpdateListing("nodevn.example.com", ListingUpdate{City: &city, CityEn: &cityEn}); err != nil {
		t.Fatal(err)
	}
	seedHeartbeats(t, fa, map[string]string{"inst-vn": "site-vn", "inst-jp": "site-jp"}, map[string][]int64{
		"inst-vn": {now - 60},
		"inst-jp": {now - 16*60}, // just past the 15-minute window
	})
	seedOffers(t, fa, "inst-vn", now-30,
		pilotOffer(1, 3, 6750, "3席位", "3 Seats", true),
		pilotOffer(2, 1, 2250, "1席位", "1 Seat", true),
		pilotOffer(3, 2, 4500, "2席位", "2 Seats", true),
		pilotOffer(4, 5, 9000, "5席位", "5 Seats", false))
	seedOffers(t, fa, "inst-jp", now-3600, pilotOffer(1, 1, 999, "", "Solo", true))
	return d, fa
}

func TestHomeSummaryOffersContract(t *testing.T) {
	d, fa := offersDirectory(t)
	sum, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	if !sum.AnyOffers || len(sum.Sharers) != 1 || sum.Sharers[0].Domain != "nodevn.example.com" {
		t.Fatalf("sharers %+v anyOffers %t", sum.Sharers, sum.AnyOffers)
	}
	raw, _ := json.Marshal(sum)
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	if generic["anyOffers"] != true {
		t.Fatalf("anyOffers missing: %s", raw)
	}
	sharer := generic["sharers"].([]any)[0].(map[string]any)
	offers := sharer["offers"].([]any)
	if len(offers) != 3 {
		t.Fatalf("offers %v (disabled plan must not show)", offers)
	}
	// homepage.js sharerOfferLine/formatPrice read exactly these keys.
	first := offers[0].(map[string]any)
	for k, want := range map[string]any{"aiCategory": "Claude · Codex", "seats": float64(1), "priceCents": float64(2250),
		"currency": "USD", "period": "month", "nameZh": "1席位", "nameEn": "1 Seat"} {
		if first[k] != want {
			t.Errorf("offers[0].%s = %v, want %v", k, first[k], want)
		}
	}
	var seats []float64
	for _, o := range offers {
		seats = append(seats, o.(map[string]any)["seats"].(float64))
	}
	if seats[0] != 1 || seats[1] != 2 || seats[2] != 3 {
		t.Errorf("order by seats: %v", seats)
	}
	start := sharer["starting"].(map[string]any)
	if start["priceCents"] != float64(2250) || start["seats"] != float64(1) {
		t.Errorf("starting %v", start)
	}
	// The offline node keeps its row but shows no plans.
	for _, g := range sum.Groups {
		for _, n := range g.Nodes {
			if n.Domain == "nodejp.example.com" && (len(n.Offers) != 0 || n.Starting != nil || n.Online) {
				t.Errorf("offline node shows plans: %+v", n)
			}
			if n.Offers == nil {
				t.Errorf("%s offers is null, want []", n.Domain)
			}
		}
	}
	if !strings.Contains(string(raw), `"sharersEmpty":false,"anyOffers":true`) {
		t.Errorf("top-level order: %s", raw)
	}
	// Node goes offline: no sharers, no prices.
	fa.now += 20 * 60
	sum, _ = d.HomeSummary()
	if sum.AnyOffers || len(sum.Sharers) != 0 {
		t.Errorf("offline: anyOffers %t sharers %d", sum.AnyOffers, len(sum.Sharers))
	}
}

func TestHomeSummaryNoOffersTable(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, _ := NewDirectory(fa)
	if err := d.Deployed("site-vn", "owner-uid", "NodeVN.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	sum, err := d.HomeSummary()
	if err != nil || sum.AnyOffers {
		t.Fatalf("%v %+v", err, sum)
	}
	raw, _ := json.Marshal(sum)
	if !strings.Contains(string(raw), `"offers":[],"starting":null`) {
		t.Errorf("json: %s", raw)
	}
}

// Owner 2026-11-11: cards are short and never show plans or buy
// buttons; the plans live on the node detail page (online nodes only).
func TestNetworkCardsCarryNoPlans(t *testing.T) {
	d, fa := offersDirectory(t)
	if _, err := fa.DB().Exec(`UPDATE partner_sites SET featured=1, plan='Pro'`); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"zh", "en"} {
		html, err := d.Render(lang, RenderOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html, `id="featured-track"`) {
			t.Fatalf("%s: featured strip missing", lang)
		}
		for _, bad := range []string{"badge-offer", "badge-buy", "badge-plan", "node-badges", "席位 ·", "Seat ·", "$22.50", "/seat-checkout", "购买", ">Buy<", "加入时间", ".badge-buy{"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: card shows %q", lang, bad)
			}
		}
		href := `href="/network/node/nodevn.example.com?lang=` + lang + `"`
		if strings.Count(html, href) != 2 { // featured + grid card: one whole-card link each
			t.Errorf("%s: detail links = %d", lang, strings.Count(html, href))
		}
		if strings.Contains(html, `href="/network/visit/`) || strings.Contains(html, `target="_blank"`) {
			t.Errorf("%s: card links straight to the node site", lang)
		}
	}
}

func TestNodePagePlansAndBuyRules(t *testing.T) {
	d, fa := offersDirectory(t)
	buy := regexp.MustCompile(`<a class="ow-btn ow-btn--primary node-buy" rel="nofollow" href="([^"]+)">([^<]+)</a>`)
	// No market announcement: plans listed, no buy.
	_, zh, found, err := d.NodePage("zh", "NodeVN.example.com")
	if err != nil || !found {
		t.Fatalf("found %t err %v", found, err)
	}
	for _, want := range []string{`<span class="node-plan-name" translate="no">1席位</span><span class="node-plan-price">$22.50/月</span></span><span class="node-plan-sub`, `按月自动续费`,
		`3席位`, `2席位`, `已购买？<a class="ow-link" href="/desktop/?lang=zh">在桌面端打开 ↗</a>`, `<dt>已运行</dt>`, `<dt>延迟</dt>`, `data-state="on"`} {
		if !strings.Contains(zh, want) {
			t.Errorf("zh detail lacks %q", want)
		}
	}
	if strings.Contains(zh, "5席位") || buy.MatchString(zh) {
		t.Error("disabled plan shown or buy without market")
	}
	// Fresh market announcement: one buy link per paid enabled plan.
	if _, err := fa.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_market(instance_id TEXT PRIMARY KEY, endpoint TEXT, seen INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := fa.DB().Exec(`INSERT INTO instance_market(instance_id,endpoint,seen) VALUES('inst-vn','https://gw.example.com',?)`, fa.Now()-30); err != nil {
		t.Fatal(err)
	}
	_, zh, _, _ = d.NodePage("zh", "nodevn.example.com")
	links := buy.FindAllStringSubmatch(zh, -1)
	if len(links) != 3 || links[0][1] != "/seat-checkout?instance=inst-vn&amp;offer=2" || links[0][2] != "购买" {
		t.Fatalf("zh buy links %v", links)
	}
	_, en, _, _ := d.NodePage("en", "nodevn.example.com")
	if l := buy.FindAllStringSubmatch(en, -1); len(l) != 3 || l[0][2] != "Buy" || !strings.Contains(en, "1 Seat</span><span class=\"node-plan-price\">$22.50/month</span></span><span class=\"node-plan-sub") || !strings.Contains(en, "Renews monthly") || !strings.Contains(en, "Already bought?") || !strings.Contains(en, `href="/desktop/?lang=en"`) {
		t.Fatalf("en detail: %v", l)
	}
	// Offline node: grey, no plans, no buy, no visit link.
	_, jp, found, _ := d.NodePage("zh", "nodejp.example.com")
	if !found || !strings.Contains(jp, "node-offline") || strings.Contains(jp, `class="node-plan"`) || strings.Contains(jp, "$9.99") ||
		buy.MatchString(jp) || strings.Contains(jp, "/network/visit/") || strings.Contains(jp, "/portal/login?go=1") || !strings.Contains(jp, "暂不可购买") {
		t.Errorf("offline detail: %s", jp)
	}
	// Unknown host: not found.
	if _, _, found, err := d.NodePage("zh", "nope.example.com"); found || err != nil {
		t.Errorf("unknown host found=%t err=%v", found, err)
	}
}

func TestFormatPrice(t *testing.T) {
	for _, c := range []struct {
		minor    int64
		cur, out string
	}{{2250, "USD", "$22.50"}, {5, "EUR", "€0.05"}, {0, "GBP", "£0.00"}, {120000, "VND", "VND 120000"},
		{1999, "CHF", "CHF 19.99"}, {500, "JPY", "¥500"}} {
		if got := FormatPrice(c.minor, c.cur); got != c.out {
			t.Errorf("FormatPrice(%d,%s) = %s, want %s", c.minor, c.cur, got, c.out)
		}
	}
}

func TestStartingOfferNeverMixesCurrencies(t *testing.T) {
	offers := []HomeOffer{
		{ID: 1, Seats: 1, PriceCents: 2000, Currency: "USD", Period: "month"},
		{ID: 2, Seats: 2, PriceCents: 100, Currency: "JPY", Period: "month"},
		{ID: 3, Seats: 3, PriceCents: 1500, Currency: "USD", Period: "year"},
		{ID: 4, Seats: 4, PriceCents: 1800, Currency: "USD", Period: "month"},
	}
	if s := StartingOffer(offers); s == nil || s.ID != 4 {
		t.Fatalf("starting %+v", s)
	}
}

// #39 follow-up: 6-month plans get their own per-period label.
func TestNodePlanRowsHalfYear(t *testing.T) {
	offers := []HomeOffer{{NameZh: "6个月席位", NameEn: "6-month seat", Seats: 1, PriceCents: 9900, Currency: "USD", Period: "half_year"},
		{NameZh: "1席位", NameEn: "1 Seat", Seats: 1, PriceCents: 2250, Currency: "USD", Period: "month"}}
	zh, _ := nodePlanRows(offers, "", SiteRow{}, "zh", nil, nil, 0, false, nil, "")
	en, _ := nodePlanRows(offers, "", SiteRow{}, "en", nil, nil, 0, false, nil, "")
	if !strings.Contains(zh, "6个月席位</span><span class=\"node-plan-price\">$99.00/6个月") || !strings.Contains(zh, "$22.50/月") ||
		!strings.Contains(en, "$99.00/6 months") || !strings.Contains(en, "$22.50/month") {
		t.Fatalf("%s | %s", zh, en)
	}
}

// The owner sees 「这是你的节点 · 管理」 and no buying UI; another viewer
// does not (public rows carry no owner id, the page asks the store).
func TestNodePageOwnerLine(t *testing.T) {
	d, fa := offersDirectory(t)
	if _, err := fa.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_market(instance_id TEXT PRIMARY KEY, endpoint TEXT, seen INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := fa.DB().Exec(`INSERT INTO instance_market(instance_id,endpoint,seen) VALUES('inst-vn','https://gw.example.com',?)`, fa.Now()-30); err != nil {
		t.Fatal(err)
	}
	_, mine, _, _ := d.NodePageFor("zh", "nodevn.example.com", "owner-uid")
	if !strings.Contains(mine, `class="ow-card__meta node-owner-line">这是你的节点`) || strings.Contains(mine, "node-buy\"") || strings.Contains(mine, "已购买？") {
		t.Errorf("owner view: %s", mine)
	}
	_, other, _, _ := d.NodePageFor("zh", "nodevn.example.com", "someone-else")
	if strings.Contains(other, "node-owner-line\">") || !strings.Contains(other, `node-buy"`) {
		t.Errorf("other viewer: %s", other)
	}
}
