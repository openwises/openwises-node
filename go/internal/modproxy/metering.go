package modproxy

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"openwises/platform/internal/aiaccess"
	"openwises/platform/internal/metering"
)

// Moderation refusals shown to API clients, in English and Chinese (one
// string: API clients show the message as is).
const (
	ContentBlockedMessage = "This request was blocked by the server's content policy. / 此请求违反服务器内容政策，已被拦截。"
	ReviewBlockedMessage  = "This request was blocked by the administrator's review policy. / 此请求被管理员审核策略拦截。"
)

// UsagePath reports the caller's own dollar usage (API key auth):
//
//	GET /__modproxy/usage  ->  {"mode":"enforce","windows":[{"period":"week",
//	  "spent_micros":..,"limit_micros":..,"remaining_micros":..,
//	  "spent":"$3.42","limit":"$20.00","remaining":"$16.58",
//	  "text_en":"Last 7 days: $3.42 of $20.00 used, $16.58 left",
//	  "text_zh":"近 7 天：已用 $3.42 / $20.00，剩余 $16.58"}]}
//	plus "families":[{"family":"claude","window":"h5","spent_micros":..,"limit_micros":..,
//	  "resets_at":"...","percent":40}] for per-AI-family allowances (MODPROXY_LIMITS).
const UsagePath = "/__modproxy/usage"

func (p *Proxy) usage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	presented := presentedKey(r)
	uid, _, err := p.lookup(ctx, presented)
	if err == nil && uid == 0 {
		err = aiaccess.ErrAccessDenied
	}
	if err == nil {
		_, err = aiaccess.AssertCurrentKey(ctx, p.db, uid, presented, nil, false, p.decrypt, p.nowTS())
	}
	switch {
	case err == nil:
	case errors.Is(err, aiaccess.ErrUnavailable):
		writeJSON(w, 503, errorJSON("AI access verification is temporarily unavailable.", "service_unavailable"))
		return
	default:
		writeJSON(w, 401, errorJSON("Invalid API key.", "authentication_error"))
		return
	}
	ws, err := p.Meter.Usage(ctx, uid)
	if err != nil {
		writeJSON(w, 503, errorJSON(metering.UnavailableMessage, "service_unavailable"))
		return
	}
	type row struct {
		metering.WindowUsage
		SpentText     string `json:"spent"`
		LimitText     string `json:"limit,omitempty"`
		RemainingText string `json:"remaining,omitempty"`
		TextEN        string `json:"text_en"`
		TextZH        string `json:"text_zh"`
	}
	fams, err := p.Meter.FamilyUsage(ctx, uid)
	if err != nil {
		writeJSON(w, 503, errorJSON(metering.UnavailableMessage, "service_unavailable"))
		return
	}
	type famRow struct {
		metering.FamilyWindowUsage
		Percent int `json:"percent"`
	}
	// For the OpenWises IDE extension (1.0.15): the seat's plan and end,
	// the node it runs on, and the latest refused/failed call while it is
	// until a later call goes through, for at most seatErrorFresh.
	type seatInfo struct {
		Plan      string `json:"plan"`
		ExpiresAt *int64 `json:"expires_at"`
		Node      string `json:"node"`
	}
	var plan sql.NullString
	var exp sql.NullFloat64
	_ = p.db.QueryRowContext(ctx, "SELECT p.name, u.expires_at FROM users u LEFT JOIN plans p ON p.id=u.plan_id WHERE u.id=?", uid).Scan(&plan, &exp)
	seat := seatInfo{Plan: plan.String, Node: p.cfg.MainHost}
	if exp.Valid && exp.Float64 > 0 {
		e := int64(exp.Float64)
		seat.ExpiresAt = &e
	}
	lastErr, lastOK := p.seatErr.get(uid)
	if lastErr != nil && p.Now().Unix()-lastErr.At > int64(seatErrorFresh/time.Second) {
		lastErr = nil
	}
	out := struct {
		Mode      string     `json:"mode"`
		Windows   []row      `json:"windows"`
		Families  []famRow   `json:"families"`
		Seat      seatInfo   `json:"seat"`
		LastError *SeatError `json:"last_error"`
		LastOK    int64      `json:"last_ok"`
	}{Mode: p.Meter.Mode.String(), Windows: []row{}, Families: []famRow{}, Seat: seat, LastError: lastErr, LastOK: lastOK}
	for _, f := range fams {
		out.Families = append(out.Families, famRow{f, f.Percent()})
	}
	for _, u := range ws {
		x := row{WindowUsage: u, SpentText: metering.FormatUSD(u.Spent, true), TextEN: u.Text("en"), TextZH: u.Text("zh")}
		if u.Cap > 0 {
			x.LimitText, x.RemainingText = metering.FormatUSD(u.Cap, false), metering.FormatUSD(u.Remaining, false)
		}
		out.Windows = append(out.Windows, x)
	}
	b, _ := json.Marshal(out)
	writeJSON(w, 200, string(b))
}

// cutEvent is the last stream event sent when a dollar limit stops a
// stream: Anthropic's error event on /v1/messages, an OpenAI-style error
// chunk elsewhere.
func cutEvent(path, msg string) string {
	payload := map[string]any{"type": "usage_limit_reached", "message": msg, "code": "usage_limit_reached"}
	if strings.HasSuffix(strings.TrimRight(path, "/"), "/messages") {
		b, _ := json.Marshal(map[string]any{"type": "error", "error": payload})
		return "event: error\ndata: " + string(b) + "\n\n"
	}
	b, _ := json.Marshal(map[string]any{"error": payload})
	return "data: " + string(b) + "\n\n"
}
