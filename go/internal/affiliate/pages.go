package affiliate

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Page layer (ports website/affiliate_pages.py @ main fe28ac8, whose
// text is unchanged since 1f29365): the user affiliate center and the
// admin affiliates page. The helpers below port portal_web.field and
// portal_web.form_start byte for byte — the portal package's own
// field helper is a different, P0-shell markup and must not be used
// here. Escaping is Python html.escape(quote=True) semantics, the
// same replacer the directory package uses.

var pagesEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&#x27;",
)

func pagesEsc(s string) string { return pagesEscaper.Replace(s) }

// Money ports affiliate_pages.money: "$" for USD, otherwise the
// currency code plus a space, then the cent amount as a float with
// thousands separators and two decimals.
func Money(cents int64, currency string) string {
	if currency == "" {
		currency = "USD"
	}
	prefix := currency + " "
	if currency == "USD" {
		prefix = "$"
	}
	return prefix + pagesComma2(float64(cents)/100)
}

func pagesComma2(v float64) string {
	neg := v < 0
	if neg {
		v = -v
	}
	s := strconv.FormatFloat(v, 'f', 2, 64)
	intPart, fracPart := s, ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart, fracPart = s[:i], s[i:]
	}
	var b strings.Builder
	for i, ch := range intPart {
		if i > 0 && (len(intPart)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(ch)
	}
	out := b.String() + fracPart
	if neg {
		out = "-" + out
	}
	return out
}

// Pct ports affiliate_pages.pct: Python's %g formatting of bp/100.
func Pct(bp int64) string {
	return strconv.FormatFloat(float64(bp)/100, 'g', 6, 64) + "%"
}

// Day ports affiliate_pages.day: UTC calendar date of a unix
// timestamp (0 for a missing one).
func Day(ts int64) string {
	return time.Unix(ts, 0).UTC().Format("2006-01-02")
}

var statusEN = map[string]string{"pending": "Pending approval", "approved": "Approved", "paid": "Paid", "reversed": "Reversed"}
var statusZH = map[string]string{"pending": "待审核", "approved": "已批准", "paid": "已打款", "reversed": "已撤销"}

// pagesField ports portal_web.field exactly (label and kind are
// inserted unescaped, value and placeholder are escaped).
func pagesField(name, label, value, kind, placeholder string, required bool, autocomplete string) string {
	out := `<label for="` + name + `">` + label + `</label><input id="` + name + `" name="` + name + `" type="` + kind + `" value="` + pagesEsc(value) + `" placeholder="` + pagesEsc(placeholder) + `" `
	if required {
		out += "required "
	}
	if autocomplete != "" {
		out += `autocomplete="` + autocomplete + `" `
	}
	return out + ">"
}

func pagesFormStart(action, csrf string) string {
	return `<form method="post" action="` + action + `"><input type="hidden" name="csrf" value="` + pagesEsc(csrf) + `">`
}

func pagesText(en bool, english, chinese string) string {
	if en {
		return english
	}
	return chinese
}

func strOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// RenderUser ports affiliate_pages.render_user: the member affiliate
// center (referral link, email invite, stats grid, payout wallet/PIN,
// payout requests, commission history, referred users).
func RenderUser(ctx context.Context, s *Service, uid, csrf, locale string) (string, error) {
	return RenderUserWith(ctx, s, uid, csrf, locale, UserPageOptions{})
}

// UserPageOptions changes RenderUser for the one-PIN-per-account
// portal (-15q).
type UserPageOptions struct {
	// AccountPIN drops the referral PIN form: the payout form asks for
	// the account 提现 PIN. PINSetup (already escaped HTML) is shown
	// instead of the payout PIN field while the account has no PIN.
	AccountPIN bool
	PINSetup   string
	// StepUp (c91, escaped HTML): the portal's standard step-up block in
	// the payout form instead of any PIN.
	StepUp string
}

// RenderUserWith is RenderUser with options.
func RenderUserWith(ctx context.Context, s *Service, uid, csrf, locale string, opts UserPageOptions) (string, error) {
	en := locale == "en"
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return "", err
	}
	sum, err := s.Summary(ctx, uid)
	if err != nil {
		return "", err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return "", err
	}
	link := s.a.Origin() + "/r/" + aff.ReferralCode
	var b strings.Builder
	b.WriteString(`<span class="eyebrow">` + pagesText(en, "Affiliate", "推荐佣金") + `</span><h1>` + pagesText(en, "Affiliate center.", "推荐佣金中心。") + `</h1>`)
	b.WriteString(`<p class="muted">` + pagesText(en, "Share your link. When people you refer buy a license, you earn a one-time commission on their first payment.", "分享你的专属链接。经你推荐的用户首次付款，你可获得一次性佣金。") + `</p>`)
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Your referral link", "你的推荐链接") + `</h2>`)
	b.WriteString(`<label>` + pagesText(en, "Referral link", "推荐链接") + `</label><input readonly value="` + pagesEsc(link) + `" onclick="this.select()">`)
	rate := settings["default_bp"]
	if aff.CommissionBP != nil {
		rate = *aff.CommissionBP
	}
	b.WriteString(`<p class="small muted">` + pagesText(en, "Your code", "你的推荐码") + `：<code>` + pagesEsc(aff.ReferralCode) + `</code> · ` + pagesText(en, "Current rate", "当前佣金比例") + `：<strong>` + Pct(rate) + `</strong></p></div>`)
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Invite by email", "邮件邀请") + `</h2>`)
	b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="invite">`)
	b.WriteString(pagesField("email", pagesText(en, "Email address", "对方邮箱"), "", "email", "friend@example.com", false, ""))
	b.WriteString(`<button class="outline">` + pagesText(en, "Send invitation", "发送邀请") + `</button></form>`)
	b.WriteString(`<p class="small muted">` + pagesText(en, "Up to 20 invitations per day. The email contains your referral link.", "每天最多发送 20 封，邮件中包含你的推荐链接。") + `</p></div>`)
	stats := []struct{ label, value string }{
		{pagesText(en, "Clicks", "点击"), strconv.FormatInt(sum.Clicks, 10)},
		{pagesText(en, "Signups", "注册"), strconv.FormatInt(sum.Signups, 10)},
		{pagesText(en, "Total earned", "累计佣金"), Money(sum.Earned, "USD")},
		{pagesText(en, "Pending approval", "待审核"), Money(sum.Pending, "USD")},
		{pagesText(en, "Approved", "已批准"), Money(sum.Approved, "USD")},
		{pagesText(en, "Available for payout", "可提现"), Money(sum.Eligible, "USD")},
		{pagesText(en, "In payout", "打款中"), Money(sum.InPayout, "USD")},
		{pagesText(en, "Paid out", "已打款"), Money(sum.Paid, "USD")},
	}
	b.WriteString(`<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:12px;margin:16px 0">`)
	for _, st := range stats {
		b.WriteString(`<div class="panel" style="margin:0;padding:14px 16px"><div class="muted small">` + st.label + `</div><div style="font-size:22px;font-weight:750;margin-top:4px">` + st.value + `</div></div>`)
	}
	b.WriteString(`</div>`)
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Payout", "收款与提现") + `</h2>`)
	if aff.PayoutLocked != 0 {
		b.WriteString(`<p>` + pagesText(en, "Payout wallet", "收款钱包") + `：<strong>` + pagesEsc(strOr(aff.PayoutMethod)) + `</strong> · ` + pagesEsc(strOr(aff.PayoutAddress)) + ` <span class="badge">` + pagesText(en, "Locked", "已锁定") + `</span></p>`)
		b.WriteString(`<p class="small muted">` + pagesText(en, "The wallet is locked. Only an admin can unlock it.", "钱包已锁定，只有管理员可以解锁。") + `</p>`)
	} else {
		b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="wallet">`)
		b.WriteString(`<label for="method">` + pagesText(en, "Method", "收款方式") + `</label><select id="method" name="method">`)
		for _, opt := range []struct{ v, t string }{
			{"paypal", "PayPal"},
			{"crypto", "Crypto"},
			{"bank", pagesText(en, "Bank transfer", "银行转账")},
		} {
			sel := ""
			if strOr(aff.PayoutMethod) == opt.v && aff.PayoutMethod != nil {
				sel = "selected"
			}
			b.WriteString(`<option value="` + opt.v + `" ` + sel + `>` + opt.t + `</option>`)
		}
		b.WriteString(`</select>` + pagesField("address", pagesText(en, "Address / details", "地址 / 收款信息"), strOr(aff.PayoutAddress), "text", pagesText(en, "PayPal email · chain:address · bank details", "PayPal 邮箱 · 链:地址 · 银行信息"), false, ""))
		b.WriteString(`<button>` + pagesText(en, "Save wallet", "保存钱包") + `</button></form>`)
		if strOr(aff.PayoutMethod) != "" {
			b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="lock"><button class="outline">` + pagesText(en, "Lock wallet", "锁定钱包") + `</button></form>`)
		}
	}
	limits := `<p class="small muted">` + pagesText(en, "Minimum payout: ", "最低提现：") + Money(settings["min_payout_cents"], "USD") + ` · ` + pagesText(en, "Hold: ", "冻结期：") + strconv.FormatInt(settings["hold_days"], 10) + pagesText(en, " days after payment", " 天（付款后）") + `</p>`
	switch {
	case opts.StepUp != "":
		b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="payout">` + opts.StepUp)
		b.WriteString(limits)
		b.WriteString(`<button class="primary">` + pagesText(en, "Request payout", "申请提现") + `</button></form></div>`)
	case opts.AccountPIN && opts.PINSetup != "":
		b.WriteString(opts.PINSetup + limits + `</div>`)
	case opts.AccountPIN:
		b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="payout">`)
		b.WriteString(pagesField("pin", pagesText(en, "Payout PIN", "提现 PIN"), "", "password", "", false, "off"))
		b.WriteString(limits)
		b.WriteString(`<button class="primary">` + pagesText(en, "Request payout", "申请提现") + `</button></form></div>`)
	default:
		b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="pin">`)
		if strOr(aff.PINHash) != "" {
			b.WriteString(pagesField("current_pin", pagesText(en, "Current PIN", "当前 PIN"), "", "password", "", false, "off"))
		}
		b.WriteString(pagesField("pin", pagesText(en, "New 6-digit PIN", "设置 6 位 PIN"), "", "password", "", false, "off"))
		b.WriteString(`<button class="outline">` + pagesText(en, "Save PIN", "保存 PIN") + `</button></form>`)
		b.WriteString(pagesFormStart("/account/affiliate", csrf) + `<input type="hidden" name="action" value="payout">`)
		b.WriteString(pagesField("pin", pagesText(en, "Payout PIN", "提现 PIN"), "", "password", "", false, "off"))
		b.WriteString(limits)
		b.WriteString(`<button class="primary">` + pagesText(en, "Request payout", "申请提现") + `</button></form></div>`)
	}
	requests, err := s.PayoutRequests(ctx, uid)
	if err != nil {
		return "", err
	}
	if len(requests) > 0 {
		b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Payout requests", "提现记录") + `</h2>`)
		for _, r := range requests {
			b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + Day(r.Created) + ` · ` + pagesEsc(r.Method) + `</span><span>` + Money(r.Amount, r.Currency) + ` · ` + pagesEsc(r.Status) + `</span></div>`)
		}
		b.WriteString(`</div>`)
	}
	rows, err := s.Commissions(ctx, uid, 100)
	if err != nil {
		return "", err
	}
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Commission history", "佣金记录") + `</h2>`)
	if len(rows) == 0 {
		b.WriteString(`<p class="muted">` + pagesText(en, "No commissions yet.", "暂无佣金记录。") + `</p>`)
	}
	for _, r := range rows {
		status := statusZH[r.Status]
		if en {
			status = statusEN[r.Status]
		}
		b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + Day(r.Created) + ` · ` + pagesText(en, "Order", "订单") + ` ` + Money(r.OrderAmount, r.Currency) + ` × ` + Pct(r.PctBP) + `</span><span><strong>` + Money(r.Amount, r.Currency) + `</strong> · ` + status + `</span></div>`)
	}
	b.WriteString(`</div>`)
	refs, err := s.ReferredUsers(ctx, uid)
	if err != nil {
		return "", err
	}
	if len(refs) > 0 {
		b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Referred users", "推荐用户") + `</h2>`)
		for _, r := range refs {
			b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + pagesEsc(r.Email) + `</span><span class="muted small">` + Day(r.At) + `</span></div>`)
		}
		b.WriteString(`</div>`)
	}
	return b.String(), nil
}

// RenderAdmin ports affiliate_pages.render_admin: programme
// settings, affiliates with rate/status/wallet controls, pending
// commissions with per-row and bulk approval, pending payout
// requests. Like the Python original it reconciles first.
func RenderAdmin(ctx context.Context, s *Service, csrf, locale string) (string, error) {
	en := locale == "en"
	if _, err := s.Reconcile(ctx, 200); err != nil {
		return "", err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`<span class="eyebrow">Admin</span><h1>` + pagesText(en, "Affiliates.", "推荐佣金管理。") + `</h1>`)
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Programme settings", "计划设置") + `</h2>`)
	b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="settings">`)
	b.WriteString(pagesField("default_bp", pagesText(en, "Default rate (basis points, 2000 = 20%)", "默认比例（基点，2000 = 20%）"), strconv.FormatInt(settings["default_bp"], 10), "number", "", false, ""))
	b.WriteString(pagesField("hold_days", pagesText(en, "Hold days", "冻结天数"), strconv.FormatInt(settings["hold_days"], 10), "number", "", false, ""))
	b.WriteString(pagesField("min_payout_cents", pagesText(en, "Minimum payout (cents)", "最低提现（分）"), strconv.FormatInt(settings["min_payout_cents"], 10), "number", "", false, ""))
	b.WriteString(`<button>` + pagesText(en, "Save settings", "保存设置") + `</button></form></div>`)
	affiliates, err := s.AdminAffiliates(ctx)
	if err != nil {
		return "", err
	}
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Affiliates", "推广者") + `</h2>`)
	if len(affiliates) == 0 {
		b.WriteString(`<p class="muted">` + pagesText(en, "No affiliates yet.", "暂无推广者。") + `</p>`)
	}
	for _, f := range affiliates {
		rate := settings["default_bp"]
		if f.CommissionBP != nil {
			rate = *f.CommissionBP
		}
		b.WriteString(`<div style="border-top:1px solid #edf0f6;padding:12px 0"><div class="row"><span><strong>` + pagesEsc(f.Email) + `</strong> · <code>` + pagesEsc(f.ReferralCode) + `</code> · ` + pagesText(en, "Signups", "注册") + ` ` + strconv.FormatInt(f.Signups, 10) + ` · ` + pagesText(en, "Earned", "累计") + ` ` + Money(f.Earned, "USD") + `</span><span class="badge">` + pagesEsc(f.Status) + `</span></div>`)
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="rate"><input type="hidden" name="user" value="` + pagesEsc(f.UserID) + `"><div class="row"><span>` + pagesText(en, "Rate (bp)", "比例（基点）") + `</span><span><input name="bp" type="number" value="` + strconv.FormatInt(rate, 10) + `" style="width:110px;display:inline-block"> <button>` + pagesText(en, "Save", "保存") + `</button></span></div></form>`)
		nextStatus, toggle := "active", pagesText(en, "Activate", "恢复")
		if f.Status == "active" {
			nextStatus, toggle = "suspended", pagesText(en, "Suspend", "暂停")
		}
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="status"><input type="hidden" name="user" value="` + pagesEsc(f.UserID) + `"><input type="hidden" name="status" value="` + nextStatus + `"><button class="outline small">` + toggle + `</button></form>`)
		if f.PayoutLocked != 0 {
			b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="unlock"><input type="hidden" name="user" value="` + pagesEsc(f.UserID) + `"><button class="outline small">` + pagesText(en, "Unlock wallet", "解锁钱包") + `</button></form>`)
		}
		b.WriteString(`</div>`)
	}
	b.WriteString(`</div>`)
	pending, err := s.AdminCommissions(ctx, "pending", 200)
	if err != nil {
		return "", err
	}
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Pending commissions", "待审核佣金") + `</h2>`)
	if len(pending) > 0 {
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="bulk_approve"><button class="outline">` + pagesText(en, "Approve all pending", "全部批准") + `</button></form>`)
	}
	for _, r := range pending {
		b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + pagesEsc(r.AffiliateEmail) + ` ← ` + pagesEsc(r.ReferredEmail) + `<br><small class="muted">` + Day(r.Created) + ` · ` + pagesText(en, "Order", "订单") + ` ` + Money(r.OrderAmount, r.Currency) + ` × ` + Pct(r.PctBP) + ` · ` + pagesText(en, "eligible", "可提现") + ` ` + Day(r.EligibleAt) + `</small></span><span><strong>` + Money(r.Amount, r.Currency) + `</strong> `)
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="approve"><input type="hidden" name="commission" value="` + strconv.FormatInt(r.ID, 10) + `"><button class="small">` + pagesText(en, "Approve", "批准") + `</button></form> `)
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="reject"><input type="hidden" name="commission" value="` + strconv.FormatInt(r.ID, 10) + `"><button class="outline small">` + pagesText(en, "Reject", "驳回") + `</button></form></span></div>`)
	}
	if len(pending) == 0 {
		b.WriteString(`<p class="muted">` + pagesText(en, "Nothing pending.", "暂无待审核。") + `</p>`)
	}
	b.WriteString(`</div>`)
	requests, err := s.AdminPayoutRequests(ctx, "pending")
	if err != nil {
		return "", err
	}
	b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Payout requests", "提现申请") + `</h2>`)
	if len(requests) == 0 {
		b.WriteString(`<p class="muted">` + pagesText(en, "No pending payout requests.", "暂无待处理提现。") + `</p>`)
	}
	for _, r := range requests {
		b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + pagesEsc(r.Email) + `<br><small class="muted">` + Day(r.Created) + ` · ` + pagesEsc(r.Method) + ` · ` + pagesEsc(r.Address) + `</small></span><span><strong>` + Money(r.Amount, r.Currency) + `</strong> `)
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="payout_paid"><input type="hidden" name="request" value="` + strconv.FormatInt(r.ID, 10) + `"><button class="small">` + pagesText(en, "Mark paid", "标记已付") + `</button></form> `)
		b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="payout_reject"><input type="hidden" name="request" value="` + strconv.FormatInt(r.ID, 10) + `"><button class="outline small">` + pagesText(en, "Reject", "驳回") + `</button></form></span></div>`)
	}
	b.WriteString(`</div>`)
	// Q33.b (Go-only): PayPal payouts whose outcome is not yet proven.
	// Shown only when there are any, so the page is otherwise the
	// Python original.
	var open []*AdminPayoutRequest
	for _, st := range []string{"uncertain", "processing"} {
		rows, err := s.AdminPayoutRequests(ctx, st)
		if err != nil {
			return "", err
		}
		open = append(open, rows...)
	}
	if len(open) > 0 {
		b.WriteString(`<div class="panel"><h2 class="section-title">` + pagesText(en, "Payouts to reconcile", "待对账提现") + `</h2><p class="muted">` +
			pagesText(en, "Submitted to PayPal but not yet proven paid. Reconcile reads the batch from PayPal (never sends again); if the outcome was lost, enter the batch id from the PayPal dashboard.",
				"已提交 PayPal 但尚未确认到账。对账只从 PayPal 读取批次（绝不重复发送）；若提交结果丢失，请填写 PayPal 后台的批次号。") + `</p>`)
		for _, r := range open {
			note := ""
			if r.Note != nil {
				note = *r.Note
			}
			b.WriteString(`<div class="row" style="border-top:1px solid #edf0f6;padding:10px 0"><span>` + pagesEsc(r.Email) + ` · <span class="badge">` + pagesEsc(r.Status) + `</span><br><small class="muted">` + Day(r.Created) + ` · ` + pagesEsc(r.Method) + ` · ` + pagesEsc(r.Address) + ` · ` + pagesEsc(note) + `</small></span><span><strong>` + Money(r.Amount, r.Currency) + `</strong> `)
			b.WriteString(pagesFormStart("/admin/affiliates", csrf) + `<input type="hidden" name="action" value="payout_reconcile"><input type="hidden" name="request" value="` + strconv.FormatInt(r.ID, 10) + `"><input name="batch" maxlength="200" placeholder="` + pagesText(en, "PayPal batch id (if unknown)", "PayPal 批次号（未知时填写）") + `" style="width:200px;display:inline-block"> <button class="small">` + pagesText(en, "Reconcile", "对账") + `</button></form></span></div>`)
		}
		b.WriteString(`</div>`)
	}
	return b.String(), nil
}
