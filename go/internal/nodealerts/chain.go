package nodealerts

// CHAIN alert (2026-11-11, after repeated pilot outages): an end-to-end
// health pass over every bound, consented node that checks the same
// chain the public listing on /network/ depends on, in order:
//
//	heartbeat  newest heartbeat within StaleAfter (15 min)
//	reports    a network report accepted within ChainReportWindow
//	tunnel     onboarding row present; tunnel route: no not-ready
//	           answer pending (tunnel_unready_count 0) and the connector
//	           delivery usable for the hostname (direct route: ok)
//	proof      the HTTPS instance proof via the node hostname passes
//	           (fresh challenge, same check as the publication)
//	entry      the registry holds a live public entry
//	listed     the node card is on the public /network/ list (passes
//	           when the owner switched the listing off)
//
// ChainPass (worker, every node-alert tick, default 5 min) stores one
// node_chain_health row per node: the per-link result and the first
// broken link with the time the chain broke (kept while it stays
// broken, cleared on a healthy pass). Scan raises one KindChain alert
// (Detail = the first broken link) once the chain has been broken for
// more than ChainBrokenAfter (10 min) and the row is fresh; it is not
// raised for a node that already has another alert (stale, auth or
// reports_refused say the same thing more precisely). MailPass mails the
// owner once per break with the plain fix (ChainFix). Nodes that are no
// longer bound or consented lose their row.

import (
	"database/sql"
	"strings"

	"openwises/platform/internal/directory"
)

const (
	KindChain = "chain"
	// ChainBrokenAfter: how long the chain must stay broken (10 min).
	ChainBrokenAfter int64 = 600
	// ChainFreshFor: a row older than this (worker stopped) is ignored.
	ChainFreshFor int64 = 1800
	// ChainReportWindow: an accepted network report within 10 min
	// (agents report every 240 s; the hub's FreshnessWindow).
	ChainReportWindow int64 = 600
)

// Chain link codes, in chain order.
const (
	LinkHeartbeat = "heartbeat"
	LinkReports   = "reports"
	LinkTunnel    = "tunnel"
	LinkProof     = "proof"
	LinkEntry     = "entry"
	LinkListed    = "listed"
)

// ChainLinks is the chain order.
var ChainLinks = []string{LinkHeartbeat, LinkReports, LinkTunnel, LinkProof, LinkEntry, LinkListed}

// RegistryView is what ChainPass needs from the onboarding registry.
type RegistryView struct {
	Found         bool
	Route         string
	Hostname      string
	TunnelUnready int64
	TunnelUsable  bool
}

// ChainProbes are the live checks (wired in liveentry over the hub
// registry, verifier, broker and installer directory). A nil probe
// fails its link.
type ChainProbes struct {
	Registry func(instanceID string) (RegistryView, error)
	Proof    func(instanceID string) bool
	Entry    func(instanceID string) bool
	// Listed returns the hostnames on the public /network/ list.
	Listed func() (map[string]bool, error)
}

// ChainRow is one node's stored chain result.
type ChainRow struct {
	InstanceID       string
	OwnerEmail       string
	OwnerDisplayName string
	Hostname         string
	CheckedAt        int64
	Links            map[string]bool
	Broken           string
	BrokenSince      int64
}

// EncodeLinks / DecodeLinks are the stored and wire form:
// "heartbeat:1,reports:1,tunnel:0,..." in chain order.
func EncodeLinks(links map[string]bool) string {
	parts := make([]string, 0, len(ChainLinks))
	for _, l := range ChainLinks {
		v := "0"
		if links[l] {
			v = "1"
		}
		parts = append(parts, l+":"+v)
	}
	return strings.Join(parts, ",")
}

// DecodeLinks parses EncodeLinks output strictly (all links, in order).
func DecodeLinks(s string) (map[string]bool, bool) {
	parts := strings.Split(s, ",")
	if len(parts) != len(ChainLinks) {
		return nil, false
	}
	out := map[string]bool{}
	for i, p := range parts {
		name, v, ok := strings.Cut(p, ":")
		if !ok || name != ChainLinks[i] || (v != "0" && v != "1") {
			return nil, false
		}
		out[name] = v == "1"
	}
	return out, true
}

// ValidLink reports whether link is a chain link code.
func ValidLink(link string) bool {
	for _, l := range ChainLinks {
		if l == link {
			return true
		}
	}
	return false
}

// directoryHost normalizes a hostname / directory domain.
func directoryHost(d string) string { return strings.ToLower(strings.TrimSpace(d)) }

const chainCandidates = `SELECT b.instance_id FROM license_authority_bindings b
 JOIN instance_network_policy p ON p.instance_id=b.instance_id AND p.allowed=1
 WHERE b.status='active' AND b.entitlement_end>?`

// ChainPass checks every bound, consented node once and stores the
// result. It returns the number of nodes checked.
func ChainPass(db *sql.DB, now int64, probes ChainProbes) (int, error) {
	rows, err := db.Query(chainCandidates+` ORDER BY b.instance_id`, now)
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var iid string
		if err := rows.Scan(&iid); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, iid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	// Nodes no longer bound or consented lose their row.
	if _, err := db.Exec(`DELETE FROM node_chain_health WHERE instance_id NOT IN (`+chainCandidates+`)`, now); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	beats, err := heartbeats(db)
	if err != nil {
		return 0, err
	}
	reports := map[string]int64{}
	if rows, err := db.Query(`SELECT instance_id,seen_at FROM instance_network_queue`); err == nil {
		for rows.Next() {
			var iid string
			var at int64
			if rows.Scan(&iid, &at) == nil {
				reports[iid] = at
			}
		}
		rows.Close()
	}
	var listed map[string]bool
	if probes.Listed != nil {
		listed, _ = probes.Listed()
	}
	// A node the owner chose not to list (partner_sites.enabled=0)
	// passes the listed link.
	hidden := map[string]bool{}
	if rows, err := db.Query(`SELECT domain FROM partner_sites WHERE enabled=0`); err == nil {
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				hidden[directoryHost(d)] = true
			}
		}
		rows.Close()
	}
	for _, iid := range ids {
		links := map[string]bool{}
		beat := beats[iid]
		links[LinkHeartbeat] = beat > 0 && now-beat <= StaleAfter
		at := reports[iid]
		links[LinkReports] = at > 0 && now-at >= 0 && now-at <= ChainReportWindow
		var view RegistryView
		if probes.Registry != nil {
			view, _ = probes.Registry(iid)
		}
		switch {
		case !view.Found:
		case view.Route == "tunnel":
			links[LinkTunnel] = view.TunnelUnready == 0 && view.TunnelUsable
		case view.Route == "direct":
			links[LinkTunnel] = true
		}
		links[LinkProof] = view.Found && probes.Proof != nil && probes.Proof(iid)
		links[LinkEntry] = view.Found && probes.Entry != nil && probes.Entry(iid)
		host := directoryHost(view.Hostname)
		links[LinkListed] = view.Found && host != "" && (listed[host] || hidden[host])
		broken := ""
		for _, l := range ChainLinks {
			if !links[l] {
				broken = l
				break
			}
		}
		if err := storeChain(db, iid, now, EncodeLinks(links), broken); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// storeChain upserts one result: the break time is kept while the chain
// stays broken in consecutive fresh passes.
func storeChain(db *sql.DB, iid string, now int64, links, broken string) error {
	var prevBroken string
	var prevSince, prevChecked int64
	err := db.QueryRow(`SELECT broken,broken_since,checked_at FROM node_chain_health WHERE instance_id=?`, iid).Scan(&prevBroken, &prevSince, &prevChecked)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	since := int64(0)
	if broken != "" {
		since = now
		if err == nil && prevBroken != "" && prevSince > 0 && prevSince <= now && now-prevChecked <= ChainFreshFor {
			since = prevSince
		}
	}
	_, err = db.Exec(`INSERT INTO node_chain_health(instance_id,checked_at,links,broken,broken_since) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET checked_at=excluded.checked_at,links=excluded.links,broken=excluded.broken,broken_since=excluded.broken_since`,
		iid, now, links, broken, since)
	return err
}

// chainBreaks: instance -> (first broken link, since) for fresh rows
// broken for more than ChainBrokenAfter. A missing table reads as none.
func chainBreaks(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT instance_id,broken,broken_since FROM node_chain_health WHERE broken<>'' AND broken_since>0 AND broken_since<? AND checked_at>=?`,
		now-ChainBrokenAfter, now-ChainFreshFor)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.code, &f.first) == nil {
			out[iid] = f
		}
	}
	return out
}

// ChainRows returns the stored chain of every freshly checked node
// (broken first, oldest break first, then healthy ones), at most
// MaxAlerts.
func ChainRows(db *sql.DB, now int64) ([]ChainRow, error) {
	rows, err := db.Query(`SELECT h.instance_id,COALESCE(a.email,''),COALESCE(p.display_name,''),h.checked_at,h.links,h.broken,h.broken_since FROM node_chain_health h
 LEFT JOIN license_authority_bindings b ON b.instance_id=h.instance_id LEFT JOIN accounts a ON a.id=b.owner_id
 LEFT JOIN profiles p ON p.uid=a.id
 WHERE h.checked_at>=? ORDER BY CASE WHEN h.broken<>'' THEN 0 ELSE 1 END,h.broken_since,h.instance_id LIMIT ?`, now-ChainFreshFor, MaxAlerts)
	if err != nil {
		if missingTable(err) {
			return []ChainRow{}, nil
		}
		return nil, err
	}
	out := []ChainRow{}
	var ids []string
	for rows.Next() {
		var r ChainRow
		var links string
		if err := rows.Scan(&r.InstanceID, &r.OwnerEmail, &r.OwnerDisplayName, &r.CheckedAt, &links, &r.Broken, &r.BrokenSince); err != nil {
			rows.Close()
			return nil, err
		}
		decoded, ok := DecodeLinks(links)
		if !ok {
			continue
		}
		r.Links = decoded
		r.OwnerDisplayName = safeOwnerDisplayName(r.OwnerDisplayName)
		out = append(out, r)
		ids = append(ids, r.InstanceID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hosts := hostnames(db, ids)
	for i := range out {
		out[i].Hostname = hosts[out[i].InstanceID]
	}
	return out, nil
}

func missingTable(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "no such table") || strings.Contains(err.Error(), "does not exist"))
}

// ChainLinkName is the bilingual name of a link (zh, en) for the
// admin chain view.
func ChainLinkName(link string) (zh, en string) {
	switch link {
	case LinkHeartbeat:
		return "心跳", "Heartbeat"
	case LinkReports:
		return "网络报告", "Network report"
	case LinkTunnel:
		return "安全通道", "Secure channel"
	case LinkProof:
		return "身份证明", "Identity proof"
	case LinkEntry:
		return "公开入口", "Public entry"
	case LinkListed:
		return "节点列表", "Node list"
	}
	return link, link
}

// ChainFix is the plain-words problem and fix for a broken link (zh,
// en). origin is the customer origin ("" gives relative links).
func ChainFix(link, instanceID, origin string) (problemZH, fixZH, problemEN, fixEN string) {
	install := origin + "/account/nodes/install"
	consent := origin + ConsentPath(instanceID)
	rerunZH, rerunEN := zhEn("在服务器上重新运行安装命令（在用户中心「安装节点」生成；不会重复安装，会修复并重启节点软件）："+install,
		"run the install command again on the server (create it under Install a node in the user center. Nothing is installed twice, it repairs and restarts the node software): "+install)
	switch link {
	case LinkHeartbeat:
		problemZH, problemEN = zhEn("节点心跳中断", "The node stopped sending heartbeats")
		fixZH, fixEN = zhEn("确认服务器已开机并联网；然后"+rerunZH, "Check that the server is on and online, then "+rerunEN)
	case LinkReports:
		problemZH, problemEN = zhEn("节点的网络报告没有送达平台", "The node's network reports are not reaching the platform")
		fixZH, fixEN = zhEn("请重新确认网络展示同意："+consent+"；仍不行就"+rerunZH, "Give network consent again: "+consent+". If it still fails, "+rerunEN)
	case LinkTunnel:
		problemZH, problemEN = zhEn("节点的安全通道未连接", "The node's secure channel is not connected")
		fixZH, fixEN = zhEn("确认服务器可以访问外网（出站 443 端口没有被防火墙拦截）；然后"+rerunZH,
			"Check that the server can reach the internet (outbound port 443 not blocked by a firewall), then "+rerunEN)
	case LinkProof:
		problemZH, problemEN = zhEn("节点网页的身份证明不可用", "The node web page's identity proof is unavailable")
		fixZH, fixEN = zhEn("平台通过节点网址取不到节点的身份证明，节点网页服务可能没有运行："+rerunZH+"；仍不行请联系 hello@openwises.com",
			"The platform cannot fetch the node's identity proof through its address, so the node web service may be down: "+rerunEN+". If it still fails, contact hello@openwises.com")
	case LinkEntry:
		problemZH, problemEN = zhEn("平台没有登记节点的公开入口", "The platform has no public entry for the node")
		fixZH, fixEN = zhEn("前面各项正常后，通常几分钟内自动恢复；超过 30 分钟仍未恢复请联系 hello@openwises.com",
			"This usually recovers by itself within minutes once the earlier links are fine. Contact hello@openwises.com if it lasts over 30 minutes")
	case LinkListed:
		problemZH, problemEN = zhEn("节点卡片没有出现在全球节点列表", "The node card is missing from the node list")
		fixZH, fixEN = zhEn("前面各项都正常，通常几分钟内自动恢复；超过 30 分钟仍未出现请联系 hello@openwises.com",
			"Every earlier link is fine, so this usually recovers by itself within minutes. Contact hello@openwises.com if it lasts over 30 minutes")
	default:
		problemZH, problemEN = zhEn("节点公开访问异常", "The node's public access is broken")
		fixZH, fixEN = zhEn("请联系 hello@openwises.com", "Contact hello@openwises.com")
	}
	return problemZH, fixZH, problemEN, fixEN
}

// ChainMail is the bilingual owner mail for one CHAIN alert.
func ChainMail(a Alert, origin string) (subject, body string) {
	zh, en := mailName(a)
	countZH, countEN := dayCount(a.DayCount)
	pzh, fzh, pen, fen := ChainFix(a.Detail, a.InstanceID, origin)
	since := Time(a.Since)
	subject = "OpenWises：节点 " + zh + " 公开访问中断" + " / OpenWises: public access to node " + en + " broken"
	body = "你好，\n\n" +
		"你的节点 " + zh + " 自 " + since + " 起无法被公开访问，已超过 10 分钟。\n" +
		"问题：" + pzh + "。\n" +
		"处理方法：" + fzh + "。\n" +
		"同一节点的同类提醒每天（UTC）最多一封。\n" + countZH +
		"\n" +
		"Hello,\n\n" +
		"Your node " + en + " cannot be reached publicly since " + since + ", more than 10 minutes.\n" +
		"Problem: " + pen + ".\n" +
		"Fix: " + fen + ".\n" +
		"You get at most one mail like this per node per day (UTC).\n" + countEN +
		"\nOpenWises\n"
	return subject, body
}

// ListedFromDirectory adapts an installer directory's public rows.
func ListedFromDirectory(public func() ([]directory.SiteRow, error)) func() (map[string]bool, error) {
	return func() (map[string]bool, error) {
		rows, err := public()
		if err != nil {
			return nil, err
		}
		out := map[string]bool{}
		for _, r := range rows {
			out[directoryHost(r.Domain)] = true
		}
		return out, nil
	}
}

// ChainRowToMap / ChainRowFromMap are the configuration-channel wire
// form of a chain row.
func ChainRowToMap(r ChainRow) map[string]any {
	return map[string]any{
		"instance_id": r.InstanceID, "owner_email": r.OwnerEmail, "hostname": r.Hostname,
		"owner_display_name": safeOwnerDisplayName(r.OwnerDisplayName),
		"checked_at":         r.CheckedAt, "links": EncodeLinks(r.Links), "broken": r.Broken, "broken_since": r.BrokenSince,
	}
}

// ChainRowFromMap validates one wire chain row (exact keys, typed
// values, known links).
func ChainRowFromMap(m map[string]any) (ChainRow, bool) {
	if len(m) != 7 && len(m) != 8 {
		return ChainRow{}, false
	}
	var r ChainRow
	if len(m) == 8 && !ownerDisplayNameFromMap(m, &r.OwnerDisplayName) {
		return ChainRow{}, false
	}
	var links string
	ok := str(m, "instance_id", &r.InstanceID) && str(m, "owner_email", &r.OwnerEmail) &&
		str(m, "hostname", &r.Hostname) && num(m, "checked_at", &r.CheckedAt) &&
		str(m, "links", &links) && str(m, "broken", &r.Broken) && num(m, "broken_since", &r.BrokenSince)
	if !ok || r.InstanceID == "" || (r.Broken != "" && !ValidLink(r.Broken)) {
		return ChainRow{}, false
	}
	if r.Links, ok = DecodeLinks(links); !ok {
		return ChainRow{}, false
	}
	return r, true
}
