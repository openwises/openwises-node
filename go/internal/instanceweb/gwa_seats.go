package instanceweb

import (
	"context"
	"net/http"
	"sync"
	"time"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/upstreamseats"
)

// Q38: the upstream seat line on /admin/upstreams. The gateway's account
// list (`accounts --json`, no secrets) gives each Claude / Codex sign-in's
// plan; upstreamseats turns that into the most seats this node may sell.
// The line shows only when the production gateway is wired (GwaWire), so
// replayed pages are unchanged.

type gwaSeatSource struct {
	run func(ctx context.Context) (string, error)
	// cli runs another gateway command (seat policy: accounts disable/enable)
	cli func(args []string) (string, error)

	mu  sync.Mutex
	at  time.Time
	out string
	err error
	// usage runs `usage --csv --days 7` (upstream_spend.go; nil = none)
	usage    func() (string, error)
	usageAt  time.Time
	usageOut string
	usageOK  bool
}

const gwaSeatCacheFor = time.Minute

func (s *gwaSeatSource) accounts(ctx context.Context, fresh bool) ([]upstreamseats.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fresh || s.at.IsZero() || time.Since(s.at) > gwaSeatCacheFor {
		s.out, s.err = s.run(ctx)
		s.at = time.Now()
	}
	if s.err != nil {
		return nil, s.err
	}
	return upstreamseats.Parse(s.out)
}

// raw returns the gateway's `accounts --json` output (same cache).
func (s *gwaSeatSource) raw(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at.IsZero() || time.Since(s.at) > gwaSeatCacheFor {
		s.out, s.err = s.run(ctx)
		s.at = time.Now()
	}
	return s.out, s.err
}

var (
	gwaSeatMu  sync.Mutex
	gwaSeatSrc = map[*App]*gwaSeatSource{}
)

// gwaWireSeats installs (c != nil) or removes the seat source of a.
func gwaWireSeats(a *App, c *gateway.Client) {
	gwaSeatMu.Lock()
	defer gwaSeatMu.Unlock()
	if c == nil {
		delete(gwaSeatSrc, a)
		return
	}
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return c.Run([]string{"accounts", "--json"}, nil)
	}, cli: func(args []string) (string, error) { return c.Run(args, nil) },
		usage: func() (string, error) { return c.Run([]string{"usage", "--csv", "--days", "7"}, nil) }}
}

func gwaSeats(a *App) *gwaSeatSource {
	gwaSeatMu.Lock()
	defer gwaSeatMu.Unlock()
	return gwaSeatSrc[a]
}

// gwaSeatContext adds seat_line / seat_warn / seat_accounts to the page.
func (a *App) gwaSeatContext(r *http.Request, ctx map[string]any) {
	src := gwaSeats(a)
	if src == nil {
		return
	}
	c := r.Context()
	en := a.lang(r) == "en"
	accts, err := src.accounts(c, false)
	if err != nil {
		ctx["seat_line"] = "上游席位：暂时读不到网关账号，无法核对可售席位。"
		if en {
			ctx["seat_line"] = "Upstream seats: the gateway's accounts can't be read right now, so seats can't be checked."
		}
		return
	}
	stored, _ := a.Store.kvValue(c, upstreamseats.DeclaredKey)
	var used int64
	if row, err := a.Store.Row(c, "SELECT COUNT(*) AS n FROM users WHERE status='active'"); err == nil && row != nil {
		used, _ = row["n"].(int64)
	}
	rep := upstreamseats.Compute(accts, upstreamseats.ParseDeclared(stored), used)
	lang := "zh"
	if en {
		lang = "en"
	}
	line, warn := rep.Line(lang)
	ctx["seat_line"], ctx["seat_warn"] = line, warn
	list := []any{}
	for _, ac := range rep.Accounts {
		if !ac.NeedsOwner() {
			continue
		}
		opts := []any{}
		for _, t := range upstreamseats.TierKeys(ac.Agent) {
			opts = append(opts, []any{t[0], t[1]})
		}
		tier := ""
		if ac.Source == upstreamseats.SourceDeclared {
			tier = ac.Tier
		}
		list = append(list, map[string]any{"id": ac.ID, "label": ac.Label, "tier": tier, "options": opts})
	}
	ctx["seat_accounts"] = list
	// Each account that has to sign in again, by name, with its own
	// 「重新登录」 (1.0.14; it was one line of text).
	lapsed := []any{}
	for _, ac := range rep.Accounts {
		if ac.Source == upstreamseats.SourceLapsed && (ac.Agent == "claude" || ac.Agent == "codex") {
			lapsed = append(lapsed, map[string]any{"label": ac.Label, "method": "native:" + ac.Agent})
		}
	}
	ctx["seat_lapsed"] = lapsed
}

// POST /admin/upstreams/seats: set or clear one account's plan.
func (a *App) gwaSeatDeclare(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	en := a.lang(r) == "en"
	fail := func(zh, eng string) (*response, error) {
		if en {
			return a.redirect(gwaUpstreamsURL+"#seats", s, "", eng), nil
		}
		return a.redirect(gwaUpstreamsURL+"#seats", s, "", zh), nil
	}
	src := gwaSeats(a)
	if src == nil {
		return fail("网关未连接。", "The gateway is not connected.")
	}
	c := r.Context()
	accts, err := src.accounts(c, true)
	if err != nil {
		return fail("暂时读不到网关账号。", "The gateway's accounts can't be read right now.")
	}
	var acct *upstreamseats.Account
	for i := range accts {
		if accts[i].ID == f.str("account") {
			acct = &accts[i]
		}
	}
	if acct == nil {
		return fail("找不到该账号。", "Account not found.")
	}
	stored, _ := a.Store.kvValue(c, upstreamseats.DeclaredKey)
	next, err := upstreamseats.Declare(stored, *acct, f.str("tier"))
	if err != nil {
		return fail("无效的套餐。", "Invalid plan.")
	}
	if err := a.Store.KVSet(c, upstreamseats.DeclaredKey, next, a.Now().Unix()); err != nil {
		return nil, err
	}
	_ = a.WriteUpstreamState(c)
	if err := a.audit(c, nil, actorOf(s), "upstream.seat-plan", acct.ID, f.str("tier")); err != nil {
		return nil, err
	}
	msg := "已保存。"
	if en {
		msg = "Saved."
	}
	return a.redirect(gwaUpstreamsURL+"#seats", s, msg, ""), nil
}

func init() {
	registerRoutes(route{methods("POST"), exact("/admin/upstreams/seats"), (*App).gwaSeatDeclare})
}
