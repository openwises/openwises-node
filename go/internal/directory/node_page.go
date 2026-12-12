package directory

import (
	"context"
	"database/sql"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/owui"
	"openwises/platform/internal/payouts"
)

// node_page.go — the public node detail page /network/node/<host>
// (owner 2026-11-11). Directory cards stay short: place, status, one
// line of facts, and a single action, the whole-card link here. This
// page carries the full facts, the node's plans with 「购买」 per paid
// plan (same rules the cards used: node online, the instance announced
// main-site selling within the online window, price > 0), and the
// secondary 「访问节点网站」 link through the counting /network/visit/
// redirect. An offline node renders grey with no plans and no buy.

// NodePathPrefix is the detail page route prefix.
const NodePathPrefix = "/network/node/"

// NodeURL is the old host-addressed detail page of a node in the given
// language. -15x: only for a legacy listing without a node number; every
// numbered node is addressed as RowURL (/n/<no>-<slug>).
func NodeURL(domain string, en bool) string {
	lang := "zh"
	if en {
		lang = "en"
	}
	return NodePathPrefix + url.PathEscape(strings.ToLower(domain)) + "?lang=" + lang
}

// RowPath is the public centre path of a listed node (-15x): /n/3-hanoi
// ("" without a node number).
func RowPath(row SiteRow) string {
	return nodepath.Path(row.NodeNo, RowSlug(row))
}

// RowSlug is the location slug of a listed node (nodepath.Slug over the
// same place the card shows, so the canonical path never 301s).
func RowSlug(row SiteRow) string {
	return nodepath.Slug(row.CityEn, row.City, row.Country)
}

// RowURL is the detail page of a listed node in the given language: the
// numbered centre path, else (legacy, no number) the old host path.
func RowURL(row SiteRow, en bool) string {
	lang := "zh"
	if en {
		lang = "en"
	}
	if p := RowPath(row); p != "" {
		return p + "?lang=" + lang
	}
	return NodeURL(row.Domain, en)
}

// rowProbe is the precheck target of a node: the centre probe path, or
// (legacy, no number) the host.
func rowProbe(row SiteRow) string {
	if row.NodeNo > 0 {
		return nodepath.ProbePath(row.NodeNo)
	}
	return row.Domain
}

// probeAttr is the latency-probe hook of a node: the centre path the
// browser resolves to the node's health URL at run time (-15x: no host in
// the page). A legacy node without a number keeps data-domain.
func probeAttr(row SiteRow) string {
	if row.NodeNo > 0 {
		return `data-probe="` + esc(nodepath.ProbePath(row.NodeNo)) + `"`
	}
	return `data-domain="` + esc(row.Domain) + `"`
}

// latencySpan is the card/detail visitor-latency fact.
func latencySpan(en bool) string {
	label := "访客延迟"
	if en {
		label = "Visitor latency"
	}
	// Hidden until this browser has a measurement (Kris 11-22: never
	// 「访客延迟 n/a」); latency.js shows it with the milliseconds.
	return `<span class="node-lat" hidden><span class="node-k">` + label + `</span> ` + LatencySlot("") + `</span>`
}

// CompactCardStyle is the compact node card (Kris 2026-11-29; mock
// approved): about four short lines, equal heights in a row, 260 px
// minimum and 1–4 columns, one link per card with a lift on hover and a
// focus ring; my own node has a 1 px accent border, offline cards a
// dashed one. Colours are site tokens (good / fair / slow have dark
// variants in color-mode.css).
const CompactCardStyle = `
.openwises-directory-page .node-grid{grid-template-columns:repeat(auto-fill,minmax(min(260px,100%),1fr));grid-auto-rows:1fr;gap:var(--ow-grid-gap,16px)}
.openwises-directory-page .nc{position:relative;display:flex;flex-direction:column;gap:8px;min-width:0;box-sizing:border-box;padding:var(--ow-card-pad,20px);border:1px solid var(--openwises-border);border-radius:var(--ow-card-radius,14px);background:var(--openwises-surface);color:var(--openwises-ink);transition:transform .12s ease,box-shadow .12s ease,border-color .12s ease}
.openwises-directory-page .nc:hover{transform:translateY(-2px);box-shadow:0 6px 18px color-mix(in srgb,var(--openwises-ink) 10%,transparent);border-color:var(--openwises-border-hover,var(--openwises-border))}
.openwises-directory-page .nc:has(.node-visit-link:focus-visible){outline:2px solid var(--openwises-focus);outline-offset:2px}
.openwises-directory-page .nc .node-visit-link{position:absolute;inset:0;z-index:1;border-radius:inherit;outline:none}
.openwises-directory-page .nc.my-node{border-color:color-mix(in srgb,var(--openwises-primary) 70%,var(--openwises-border))}
.openwises-directory-page .nc.node-offline{border-style:dashed;border-color:color-mix(in srgb,var(--openwises-border) 80%,var(--openwises-muted))}
.openwises-directory-page .nc-badges{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px;min-width:0}
.openwises-directory-page .nc .nc-joined{font-size:12px;color:var(--openwises-muted)}
.openwises-directory-page .nc-r1{display:flex;align-items:center;gap:6px;min-width:0}
.openwises-directory-page .nc .node-cc{flex:none;font-size:11px;font-weight:600;line-height:1;letter-spacing:.04em;padding:3px 5px;border:1px solid var(--openwises-border);border-radius:5px;color:var(--openwises-muted)}
.openwises-directory-page .nc .nc-title{font-weight:600;font-size:18px;line-height:1.3;white-space:normal;overflow-wrap:anywhere;min-width:0;color:var(--openwises-ink-strong,var(--openwises-ink))}
.openwises-directory-page .nc .nc-no{font-weight:600;color:var(--openwises-muted);margin-left:4px}
.openwises-directory-page .nc .nc-mine{flex:none;display:inline-flex;align-items:center;gap:3px;font-size:12px;font-weight:600;line-height:1.4;padding:1px 6px;border-radius:999px;background:var(--openwises-primary-soft,var(--openwises-surface-muted));color:var(--openwises-ink)}
.openwises-directory-page .nc .nc-mine svg{width:12px;height:12px;fill:none;stroke:currentColor;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
.openwises-directory-page .nc .badge{flex:none;font-size:11px;padding:1px 6px}
.openwises-directory-page .nc .node-state{margin:0 0 0 auto;flex:none;display:inline-flex;align-items:center;gap:5px;font-size:12px;white-space:nowrap;color:var(--openwises-muted)}
.openwises-directory-page .nc .node-state .node-dot{width:7px;height:7px;border-radius:50%;background:var(--openwises-muted-soft,var(--openwises-muted));box-shadow:none;animation:none}
.openwises-directory-page .nc .node-state[data-state=available]{color:var(--openwises-good-ink)}
.openwises-directory-page .nc .node-state[data-state=available] .node-dot{background:var(--openwises-good)}
.openwises-directory-page .nc-meta{font-size:13px;color:var(--openwises-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.openwises-directory-page .nc .node-lat .node-k{color:inherit;font-weight:400}
.openwises-directory-page .nc .node-latency[data-band=good]{color:var(--openwises-good-ink)}
.openwises-directory-page .nc .node-latency[data-band=fair]{color:var(--openwises-fair)}
.openwises-directory-page .nc .node-latency[data-band=slow]{color:var(--openwises-slow)}
.openwises-directory-page .nc .node-latency:not([data-band]){color:var(--openwises-muted-soft,var(--openwises-muted))}
.openwises-directory-page .nc .nc-seat{align-self:flex-start;font-size:12px;font-weight:600;line-height:1.5;padding:1px 8px;border-radius:999px;background:var(--openwises-surface-muted);color:var(--openwises-muted);white-space:nowrap}
.openwises-directory-page .nc .nc-seat.free{background:var(--openwises-good-bg);color:var(--openwises-good-ink)}
.openwises-directory-page .nc-foot{display:flex;align-items:center;gap:14px;margin-top:auto;padding-top:4px;font-size:12px;color:var(--openwises-muted)}
.openwises-directory-page .nc-foot svg{width:14px;height:14px;flex:none;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.openwises-directory-page .nc .stat-views{display:inline-flex;align-items:center;gap:4px;margin:0;font-size:12px;color:inherit}
.openwises-directory-page .nc .like-form{position:relative;z-index:2;display:inline-flex;margin:0}
html body.openwises-directory-page .nc .like-btn{all:unset;position:relative;z-index:2;display:inline-flex;align-items:center;gap:4px;height:auto;min-height:0;padding:2px 4px;margin:-2px -4px;border:0!important;border-radius:6px;background:transparent!important;box-shadow:none!important;color:inherit!important;font-size:12px;cursor:pointer}
html body.openwises-directory-page .nc .like-btn:is(:hover,.liked){color:var(--openwises-slow)!important}
html body.openwises-directory-page .nc .like-btn.liked svg{fill:currentColor}
html body.openwises-directory-page .nc .like-btn:focus-visible{outline:2px solid var(--openwises-focus)}
html body.openwises-directory-page .nc .like-btn[disabled]{opacity:.6}
@media(prefers-reduced-motion:reduce){.openwises-directory-page .nc,.openwises-directory-page .nc:hover{transition:none;transform:none}}
.openwises-directory-page .node-lat[hidden]{display:none!important}
.openwises-directory-page .nc .node-soon{margin-left:auto;flex:none;font-size:12px;font-weight:600;padding:1px 8px;border-radius:999px;background:var(--openwises-warning-bg);color:var(--openwises-warning);white-space:nowrap}
.openwises-directory-page .nc .node-full{color:var(--openwises-link);font-weight:600}
@media(max-width:720px){.openwises-directory-page .continent-tabs{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:thin}.openwises-directory-page .continent-tab{flex:none;padding:10px 14px;white-space:nowrap}}
`

// FeaturedCardStyle adds the 精选 treatment on top of the compact card
// (Kris 2026-11-29: warm, light tones only, no green, teal or red): a
// 2 px light-gold → apricot border and the ★ 精选 badge in the same
// gradient with dark text; a muted amber outline in dark mode.
const FeaturedCardStyle = `
:root{--ow-feat-a:#f6d77a;--ow-feat-b:#f4b26b;--ow-feat-ink:#3b2a10;--ow-feat-tint:color-mix(in srgb,#f6d77a 10%,var(--openwises-surface,#fff))}
html[data-openwises-color-scheme="dark"]{--ow-feat-a:#a9893f;--ow-feat-b:#9c6c3a;--ow-feat-ink:#1b1408;--ow-feat-tint:color-mix(in srgb,#a9893f 10%,var(--openwises-surface,#192b3e))}
.openwises-directory-page .featured-track{display:flex;gap:12px;overflow-x:auto;padding:6px 4px 16px}
.openwises-directory-page .featured-track .nc{flex:0 0 260px}
.openwises-directory-page .nc.featured-card{padding-top:26px;border:2px solid transparent;background:linear-gradient(var(--ow-feat-tint),var(--ow-feat-tint)) padding-box,linear-gradient(120deg,var(--ow-feat-a),var(--ow-feat-b)) border-box}
.openwises-directory-page .nc .feat-ribbon{position:absolute;top:0;right:0;z-index:2;padding:2px 10px 2px 12px;border-bottom-left-radius:10px;border-top-right-radius:12px;background:linear-gradient(120deg,var(--ow-feat-a),var(--ow-feat-b));color:var(--ow-feat-ink);font-size:12px;font-weight:700;line-height:1.5;pointer-events:none}
@media(max-width:720px){.openwises-directory-page .featured-track .nc{flex-basis:min(280px,86vw)}}
`

// NodePageStyle styles the detail page (site tokens, so light and dark
// follow the color mode).
const NodePageStyle = `.ow-facts .node-k{display:none}

.node-layout{margin-bottom:24px}
.node-detail .ow-facts{margin-top:6px}
.node-detail .ow-facts .ow-icon{width:14px;height:14px;vertical-align:-2px;color:var(--openwises-muted)}
.node-detail.node-offline{border-style:dashed}
.node-plans{list-style:none;padding:0;margin:0}
.node-plan-line{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 12px;min-width:0}
.node-plan-name{font-weight:600;font-size:16px;color:var(--openwises-ink-strong,var(--openwises-ink));overflow-wrap:anywhere}
.node-plan-price{font-weight:600;font-size:16px;white-space:nowrap}
.node-bought{margin:4px 0 0}
.node-after:empty{display:none}
.node-plan-sub{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px}
.node-fam{display:inline-flex;align-items:center;font-size:12px;font-weight:600;padding:0 6px;border:1px solid var(--openwises-border);border-radius:5px;color:var(--openwises-ink)}
.node-soldout,.node-held{display:inline-flex;flex-wrap:wrap;align-items:center;gap:6px 10px;font-size:14px}
.node-fee-note,.node-owner-line{margin:8px 0 0}
.node-sticky{position:fixed;left:0;right:0;bottom:0;z-index:60;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 16px calc(10px + env(safe-area-inset-bottom,0px));background:var(--openwises-surface);border-top:1px solid var(--openwises-border)}
.node-sticky[hidden]{display:none}
.node-sticky-price{font-weight:600}
@media(min-width:721px){.node-sticky{display:none!important}}
`

// NodeLanguageSwitch is LanguageSwitch for a detail page: each
// language links back to the same node (base = the page path without
// its query, e.g. /n/3-hanoi).
func NodeLanguageSwitch(base, lang string) string {
	var links []string
	for _, item := range []struct{ code, label string }{{"zh", "中文"}, {"en", "English"}} {
		current := ""
		if lang == item.code {
			current = ` aria-current="page"`
		}
		langAttr := "en"
		if item.code == "zh" {
			langAttr = "zh-CN"
		}
		links = append(links, `<a lang="`+langAttr+`" href="`+esc(base+"?lang="+item.code)+`"`+current+`>`+item.label+`</a>`)
	}
	summaryLabel, summaryText := "语言", "中文"
	if lang == "en" {
		summaryLabel, summaryText = "Language", "EN"
	}
	return `<details class="site-language-menu network-language-switch"><summary aria-label="` + summaryLabel + `">` + summaryText + `</summary><span class="site-language-list">` + strings.Join(links, "") + `</span></details>`
}

// renewText is the auto-renew line of a plan period.
func renewText(period string, en bool) string {
	switch {
	case period == instanceoffers.PeriodYear && en:
		return "Renews yearly"
	case period == instanceoffers.PeriodYear:
		return "按年自动续费"
	case period == instanceoffers.PeriodHalfYear && en:
		return "Renews every 6 months"
	case period == instanceoffers.PeriodHalfYear:
		return "每 6 个月自动续费"
	case en:
		return "Renews monthly"
	}
	return "按月自动续费"
}

// nodePlanRows renders the plans as row cards (Kris 2026-11-29), cheapest
// first: name and price/period; the agent families, a seats-left badge and
// 「按月续费 · 可随时取消」; one primary 「购买」 at the right. A full plan
// shows 「已满」 + 「有空位时通知我」; a plan the viewer already holds shows
// 「你已拥有 · 在桌面端打开 ↗」. The second value is the phones' sticky bar
// for the cheapest open plan ("" when none).
func nodePlanRows(offers []HomeOffer, instance string, row SiteRow, lang string, avail map[int64]nodeconfig.Availability, open map[int64]bool, left int64, leftKnown bool, held map[int64]bool, change string) (string, string) {
	en := lang == "en"
	t := func(zh, enS string) string {
		if en {
			return enS
		}
		return zh
	}
	sorted := append([]HomeOffer(nil), offers...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].PriceCents < sorted[j].PriceCents })
	var b strings.Builder
	sticky := ""
	b.WriteString(`<ul class="node-plans ow-stack">`)
	for _, o := range sorted {
		name := o.NameZh
		if en {
			name = o.NameEn
		}
		n, known := left, leftKnown
		av, capped := avail[o.ID]
		capped = capped && av.Limited
		if capped && (!known || av.Remaining < n) {
			n, known = av.Remaining, true
		}
		soldOutNow := (capped && av.SoldOut(o.Seats)) || (known && n < max(o.Seats, 1))
		price := FormatPrice(o.PriceCents, o.Currency) + instanceoffers.PerPeriod(o.Period, en)
		meta := planFamilies(o.AICategory)
		if known && !soldOutNow {
			meta += owui.Badge("good", owui.SeatsLeft(n, lang))
		}
		meta += `<span>` + esc(renewText(o.Period, en)+t(" · 可随时取消", " · cancel any time")) + `</span>`
		if o.Seats > 1 {
			meta += `<span>` + esc(t("每单 "+strconv.FormatInt(o.Seats, 10)+" 席", strconv.FormatInt(o.Seats, 10)+" seats per order")) + `</span>`
		}
		b.WriteString(`<li class="node-plan ow-card ow-card--row"><span class="node-plan-line"><span class="node-plan-name" translate="no">` + esc(name) + `</span><span class="node-plan-price">` +
			esc(price) + `</span></span><span class="node-plan-sub ow-card__meta">` + meta + `</span><span class="ow-card__actions">`)
		// -15x: /n/<no>-<slug>/buy/<offer>, never the instance id.
		href := nodepath.BuyPath(row.NodeNo, RowSlug(row), o.ID)
		if href == "" {
			href = "/seat-checkout?" + url.Values{"instance": {instance}, "offer": {strconv.FormatInt(o.ID, 10)}}.Encode()
		}
		switch {
		case held[o.ID]:
			desk := "/desktop/?lang=" + lang
			if row.NodeNo > 0 {
				desk = nodepath.Short(row.NodeNo) + "/desktop"
			}
			b.WriteString(`<span class="node-held">` + t("你已拥有", "You own this") + ` · <a class="ow-link" href="` + esc(desk) + `">` + t("在桌面端打开", "Open in Desktop") + ` ↗</a></span>`)
		case instance != "" && open[o.ID]:
			// The viewer's own open checkout (it holds their seat).
			b.WriteString(`<a class="ow-btn ow-btn--primary node-buy node-continue" rel="nofollow" href="` + esc(href) + `">` + t("继续付款", "Continue payment") + `</a>`)
		case soldOutNow:
			b.WriteString(`<span class="node-soldout">` + owui.Badge("", t("已满", "Full")) + ` <a class="ow-link" href="` + esc(WatchURL(lang, "country", row.Country)) + `">` + t("有空位时通知我", "Notify me when a seat opens") + `</a></span>`)
		case instance != "" && o.PriceCents > 0 && change == "-":
			b.WriteString(`<span class="node-held">` + t("节点更新后可换套餐", "Plan changes open after the node update") + `</span>`)
		case instance != "" && o.PriceCents > 0 && change != "":
			// centre 93 (Kris 12-06): one paid seat per node; the viewer
			// changes the plan of the seat they have.
			b.WriteString(`<a class="ow-btn ow-btn--secondary node-change" rel="nofollow" href="` + esc(change) + `">` + t("升级 / 换套餐", "Upgrade / change plan") + `</a>`)
		case instance != "" && o.PriceCents > 0:
			b.WriteString(`<a class="ow-btn ow-btn--primary node-buy" rel="nofollow" href="` + esc(href) + `">` + t("购买", "Buy") + `</a>`)
			if sticky == "" {
				sticky = `<div class="node-sticky" data-node-sticky hidden><span class="node-sticky-price">` + esc(t("最低 ", "From ")+price) + `</span><a class="ow-btn ow-btn--primary" rel="nofollow" href="` + esc(href) + `">` + t("购买", "Buy") + `</a></div>` +
					`<script>(function(){var bar=document.querySelector('[data-node-sticky]'),list=document.getElementById('plans');if(!bar||!list||!('IntersectionObserver' in window))return;new IntersectionObserver(function(e){bar.hidden=e[0].isIntersecting||innerWidth>720},{threshold:0}).observe(list)})()</script>`
			}
		}
		b.WriteString(`</span></li>`)
	}
	b.WriteString(`</ul>`)
	return b.String(), sticky
}

// planFamilies is the agent icons of a plan category (Claude / Codex).
func planFamilies(cat string) string {
	low := strings.ToLower(cat)
	out := ""
	// The family list grows (more agents): never a fixed pair.
	for _, f := range nodeconfig.Families {
		if strings.Contains(low, f) {
			out += `<span class="node-fam" data-fam="` + f + `">` + esc(nodeconfig.FamilyName(f)) + `</span>`
		}
	}
	return out
}

// serviceFeePct is the current service fee rate as a percent (the platform
// setting, payouts.ServiceFeeSettingName; the default without a row).
func (d *Directory) serviceFeePct() string {
	bps := payouts.DefaultServiceFeeBPS
	var v int64
	if err := d.a.DB().QueryRow(`SELECT value FROM platform_fee_settings WHERE name=?`, payouts.ServiceFeeSettingName).Scan(&v); err == nil && payouts.ValidServiceFeeBPS(v) {
		bps = v
	}
	if bps%100 == 0 {
		return strconv.FormatInt(bps/100, 10) + "%"
	}
	return strconv.FormatFloat(float64(bps)/100, 'f', -1, 64) + "%"
}

// npDays is 「25 天」 / "25 days".
func npDays(n int64, lang string) string {
	if lang == "en" {
		if n == 1 {
			return "1 day"
		}
		return strconv.FormatInt(n, 10) + " days"
	}
	return strconv.FormatInt(n, 10) + " 天"
}

// uptime30 is the node's share of online samples over the last 30 days
// (node_uptime_days, worker samples; ok=false without samples).
func (d *Directory) uptime30(instance string) (float64, bool) {
	if instance == "" {
		return 0, false
	}
	cut := time.Unix(cardNow()-29*86400, 0).UTC().Format("2006-01-02")
	var checks, online sql.NullInt64
	if err := d.a.DB().QueryRow(`SELECT SUM(checks),SUM(online) FROM node_uptime_days WHERE instance_id=? AND day>=?`, instance, cut).Scan(&checks, &online); err != nil || !checks.Valid || checks.Int64 == 0 {
		return 0, false
	}
	return float64(online.Int64) * 100 / float64(checks.Int64), true
}

// heldOffers is the offers of instance the customer holds a live seat of.
func (d *Directory) heldOffers(customerID, instance string) map[int64]bool {
	out := map[int64]bool{}
	if customerID == "" || instance == "" {
		return out
	}
	rows, err := d.a.DB().Query(`SELECT DISTINCT s.offer_id FROM seat_subscriptions s JOIN market_buyers mb ON mb.buyer_ref=s.buyer_ref
WHERE mb.customer_id=? AND s.instance_id=? AND s.revoked_at=0 AND s.status IN ('active','past_due','trialing') AND s.period_end>?`, customerID, instance, d.a.Now())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out
}

// PlanChangePath is the buyer's 「升级 / 换套餐」 page (portal, centre 93).
const PlanChangePath = "/account/subscriptions/change"

// paidSeat is customerID's live paid (not hand-assigned) seat on
// instance ("" when none): one paid seat per node (centre 93).
func (d *Directory) paidSeat(customerID, instance string) string {
	if customerID == "" || instance == "" {
		return ""
	}
	var ref string
	if err := d.a.DB().QueryRow(`SELECT m.seat_ref FROM seat_market m JOIN seat_subscriptions s ON s.seat_ref=m.seat_ref
JOIN seat_orders o ON o.order_ref=m.seat_ref WHERE m.customer_id=? AND m.instance_id=? AND o.mode<>'manual' AND s.revoked_at=0
AND s.status IN ('active','past_due','trialing','incomplete') AND s.period_end>? ORDER BY m.created DESC LIMIT 1`, customerID, instance, d.a.Now()).Scan(&ref); err != nil {
		return ""
	}
	return ref
}

// NodePage renders the detail page of a publicly listed node. found is
// false for an unknown host or a node the directory does not list.
func (d *Directory) NodePage(lang, host string) (title, body string, found bool, err error) {
	return d.NodePageFor(lang, host, "")
}

// NodePageFor is NodePage for signed-in customerID (""= signed out): their
// own open checkout does not count against them and shows 「继续付款」.
func (d *Directory) NodePageFor(lang, host, customerID string) (title, body string, found bool, err error) {
	en := lang == "en"
	host = strings.ToLower(strings.TrimSpace(host))
	rows, err := d.Public()
	if err != nil {
		return "", "", false, err
	}
	// Unlocated nodes are listed (位置未设置, Kris 11-22), so their page opens too.
	located := rows
	d.applySeatsLeft(located)
	var row SiteRow
	for _, x := range located {
		if strings.ToLower(x.Domain) == host {
			row, found = x, true
			break
		}
	}
	if !found {
		return "", "", false, nil
	}
	one := []SiteRow{row}
	d.numberRows(one)
	row.NodeNo = one[0].NodeNo
	live := d.Liveness()[row.Domain]
	offers, market := d.MarketOffers()
	stats, err := d.Stats()
	if err != nil {
		return "", "", false, err
	}
	if en && strings.TrimSpace(row.CityEn) != "" {
		row.City = strings.TrimSpace(row.CityEn)
	}
	counts := placeCounts(located)
	title = CardTitle(row, en, counts[[2]string{row.Country, strings.TrimSpace(row.City)}])
	info := CountryInfoOf(row.Country)
	cname := info.Zh
	if en {
		cname = info.En
	}
	placeSet := RowPlace(row).Set()

	// 2026-11-29 redesign on the design system (Kris: one card, one
	// layout): the page uses the header container; a node header panel
	// (chip, 「城市 #no」, status, a fact grid) on the left, the plans as
	// row cards and the pre-purchase check on the right (stacked on phones).
	t := func(zh, enS string) string {
		if en {
			return enS
		}
		return zh
	}
	st := stats[row.Domain]
	fact := func(k, v string) string { return `<div><dt>` + k + `</dt><dd>` + v + `</dd></div>` }
	// No 国家 fact: the country already sits under the title.
	facts := ""
	if live.Online {
		facts += fact(t("延迟", "Latency"), latencyFact(en))
	} else {
		seen := t("从未上线", "Never online")
		if live.LastSeen > 0 {
			seen = owui.Ago(live.LastSeen, cardNow(), lang)
		}
		facts += fact(t("上次在线", "Last online"), esc(seen))
	}
	// Trust facts (Kris 2026-11-29), from data we hold: 30-day uptime
	// (heartbeat samples), days running, seats sold of total. Never an IP
	// or anything derived from one.
	instance := firstNonEmpty(market[row.Domain], d.InstanceByDomain()[row.Domain])
	// Always shown; 「—」 with a tip until there is data (coordinator 11-29).
	if pct, ok := d.uptime30(instance); ok {
		facts += fact(t("近 30 天在线", "Online, last 30 days"), esc(strconv.FormatFloat(pct, 'f', 1, 64)+"%"))
	} else {
		facts += fact(t("近 30 天在线", "Online, last 30 days"), `<span title="`+esc(t("还没有足够的在线记录", "Not enough status data yet"))+`">—</span>`)
	}
	if row.JoinedAt > 0 {
		days := (cardNow() - row.JoinedAt) / 86400
		facts += fact(t("已运行", "Running for"), esc(npDays(days, lang)))
	}
	if total := cardSeatsTotal(row); total > 0 {
		used := row.SeatsUsed
		if row.UseKnown {
			used = row.UseUsed
		}
		label := t("已售席位", "Seats sold")
		if row.UseKnown {
			// Batch 4 review: 已用 = sold + manual + gift (NodeSeatCapacity).
			label, total = t("已用", "In use"), row.UseCap
		}
		facts += fact(label, esc(strconv.FormatInt(used, 10)+" / "+strconv.FormatInt(total, 10)))
	}
	facts += fact(t("点赞", "Likes"), owui.Icon("heart")+` <span class="like-count">`+strconv.FormatInt(st[1], 10)+`</span>`)
	facts += fact(t("浏览", "Views"), owui.Icon("eye")+` <span class="visit-count">`+strconv.FormatInt(st[0], 10)+`</span>`)

	backHref := "/network/?lang=" + lang
	state, stateLabel := "on", t("在线", "Online")
	if !live.Online {
		state, stateLabel = "off", t("离线", "Offline")
	}
	titleHTML := esc(title)
	if i := strings.LastIndex(title, " #"); i > 0 {
		titleHTML = esc(title[:i]) + `<span class="ow-no">` + esc(title[i+1:]) + `</span>`
	} else if row.NodeNo > 0 {
		titleHTML += `<span class="ow-no">#` + strconv.FormatInt(row.NodeNo, 10) + `</span>`
	}
	// A sharer-chosen city is a name, never translated (i18n_leak skips it too).
	if placeSet {
		titleHTML = `<span translate="no">` + titleHTML + `</span>`
	}
	panelClass := "ow-card ow-card--lg node-detail"
	if !live.Online {
		panelClass += " node-offline"
	}
	var b strings.Builder
	b.WriteString(`<style>` + StatusStyle + LiveStyle + NodePageStyle + `</style><script src="/network/status.js" defer></script>`)
	b.WriteString(`<div class="ow-page-head"><a class="ow-back" href="` + esc(backHref) + `">` + owui.Icon("back") + t("全球节点列表", "Global Nodes List") + `</a></div>`)
	b.WriteString(`<div class="ow-two node-layout"><section class="` + panelClass + `"><div class="ow-card__head">` + owui.Chip(row.Country) +
		`<h1 class="ow-card__title node-detail-title"><span class="node-probe" ` + probeAttr(row) + ` hidden></span>` + titleHTML + `</h1>` +
		owui.Status(state, stateLabel, "") + `</div>`)
	if cname != "" && !strings.Contains(title, cname) {
		b.WriteString(`<div class="ow-card__meta">` + esc(cname) + `</div>`)
	}
	// No raw hostname on the page (owner 2026-11-13).
	b.WriteString(`<dl class="ow-facts">` + facts + `</dl></section>`)
	b.WriteString(`<div class="ow-stack"><section class="ow-card ow-card--panel node-plans-panel" id="plans"><h2 class="ow-card__title">` + t("套餐", "Plans") + `</h2>`)
	// Public rows carry no owner id; ask the store for this one node.
	holdsAny := false
	owner := false
	if customerID != "" {
		var o string
		if err := d.a.DB().QueryRow(`SELECT owner FROM partner_sites WHERE domain=?`, row.Domain).Scan(&o); err == nil {
			owner = o == customerID
		}
	}
	switch {
	case owner:
		// The owner sees no buying UI (Kris 2026-11-29).
		manage := "/n/" + strconv.FormatInt(row.NodeNo, 10) + "/" + nodepath.ManageSegment
		b.WriteString(`<p class="ow-card__meta node-owner-line">` + t("这是你的节点", "This is your node") + ` · <a class="ow-link" href="` + esc(manage) + `">` + t("管理", "Manage") + ` ↗</a></p>`)
	case !live.Online:
		seen := t("从未上线", "never")
		if live.LastSeen > 0 {
			seen = owui.Ago(live.LastSeen, cardNow(), lang)
		}
		b.WriteString(`<p class="ow-card__meta node-detail-note">` + t("该节点暂时离线（上次在线 ", "This node is offline (last online ") + esc(seen) + t("），暂不可购买。", "), so it cannot be bought right now.") + `</p>`)
	case d.NotForSale(firstNonEmpty(market[row.Domain], d.InstanceByDomain()[row.Domain])):
		b.WriteString(`<p class="ow-card__meta node-detail-note">` + t("席位已满，暂不出售。", "All seats are taken; nothing is for sale right now.") + `</p>`)
	case len(offers[row.Domain]) == 0:
		b.WriteString(`<p class="ow-card__meta node-detail-note">` + t("暂未上架套餐", "No plans on sale yet") + ` · <a class="ow-link" href="` + esc(WatchURL(lang, "country", row.Country)) + `">` + t("上架时通知我", "Notify me when plans open") + `</a></p>`)
	default:
		avail, open := d.offerAvailability(market[row.Domain], offers[row.Domain], customerID)
		left, leftKnown := SeatsLeftOf(row)
		held := d.heldOffers(customerID, market[row.Domain])
		holdsAny = len(held) > 0
		change := ""
		if seat := d.paidSeat(customerID, market[row.Domain]); seat != "" {
			change = PlanChangePath + "?seat=" + url.QueryEscape(seat)
			if !nodeconfig.NodeVersionAtLeast(context.Background(), d.a.DB(), market[row.Domain], nodeconfig.PlanChangeNodeVersion) {
				change = "-" // one paid seat per node; changes after the node update
			}
		}
		rows, cheapest := nodePlanRows(offers[row.Domain], market[row.Domain], row, lang, avail, open, left, leftKnown, held, change)
		b.WriteString(rows)
		// The buyer-pays fee note (service fee + payment fee, listed
		// before paying).
		pct := d.serviceFeePct()
		b.WriteString(`<p class="ow-card__meta node-fee-note">` + t("价格 + "+pct+" 服务费 + 支付手续费，付款前分行列出", "Price + "+pct+" service fee + payment fee, itemised before you pay") + ` · <a class="ow-link" href="/help/fees?lang=` + lang + `" target="_blank" rel="noopener">` + t("费用说明", "Fees") + ` ↗</a></p>`)
		if strings.Contains(rows, `class="ow-btn ow-btn--primary node-buy"`) {
			b.WriteString(`</section>` + PrecheckFor(rowProbe(row), lang, "none") + `<section class="node-after">`)
		}
		if cheapest != "" {
			// Phones: a sticky bar with the cheapest open plan once the
			// plan list scrolls out of view (node-sticky.js-free: CSS +
			// a tiny IntersectionObserver below).
			b.WriteString(cheapest)
		}
	}
	// Nodes are SSO-only and Desktop-first (Kris 2026-11-29): bought seats
	// open in the desktop app.
	// A seat holder already sees 「你已拥有 · 在桌面端打开」 on the plan row.
	if !owner && !holdsAny {
		b.WriteString(`<p class="node-bought ow-card__meta">` + t("已购买？", "Already bought? ") + `<a class="ow-link" href="/desktop/?lang=` + lang + `">` + t("在桌面端打开", "Open in Desktop") + ` ↗</a></p>`)
	}
	b.WriteString(`</section></div></div>`)
	// The page title is the full public name (-18: 「VN 河内 #3」).
	return RowLabel(row, map[bool]string{true: "en", false: "zh"}[en]), b.String(), true, nil
}

// offerAvailability is the seats left per offer id of instance (empty
// without an instance; an offer whose count cannot be read is left out)
// and the offers with customerID's own open checkout.
func (d *Directory) offerAvailability(instance string, offers []HomeOffer, customerID string) (map[int64]nodeconfig.Availability, map[int64]bool) {
	out, open := map[int64]nodeconfig.Availability{}, map[int64]bool{}
	if instance == "" {
		return out, open
	}
	ctx, now := context.Background(), d.a.Now()
	buyer := nodeconfig.ViewerBuyer(ctx, d.a.DB(), customerID, instance)
	for _, o := range offers {
		av, err := nodeconfig.OfferAvailability(ctx, d.a.DB(), instance, nodeconfig.Offer{PlanID: o.PlanID, Name: o.Name, Category: o.AICategory, Seats: o.Seats, ExcludeBuyer: buyer}, now)
		if err == nil {
			out[o.ID] = av
		}
		open[o.ID] = nodeconfig.OpenCheckout(ctx, d.a.DB(), instance, o.ID, buyer, now) != ""
	}
	return out, open
}

// NodeLabels is the public name of every listed node, by lower-case
// domain: 「VN 河内 #3」 (-18 nodeplace; before -18 「河内 · 越南」).
// Account pages and the Desktop API show it instead of the raw hostname.
func (d *Directory) NodeLabels(en bool) map[string]string {
	out := map[string]string{}
	rows, err := d.Public()
	if err != nil {
		return out
	}
	lang := map[bool]string{true: "en", false: "zh"}[en]
	d.numberRows(rows)
	for _, row := range rows {
		// -18: the public name 「VN 河内 #3」 (nodeplace), never a nickname.
		out[strings.ToLower(row.Domain)] = RowLabel(row, lang)
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
