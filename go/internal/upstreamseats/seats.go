// Package upstreamseats (Q38) works out how many member seats a node can
// sell from the Claude / Codex subscription accounts signed in on its
// native gateway, so the node never sells more seats than its accounts
// carry.
//
// Detection reads the gateway's own account list (`accounts --json`: agent,
// plan, signed-in state; no token or secret is read). Plans resolve through
// the directory seat catalog (directory.TierKey / DefaultSeatTiers), so the
// numbers match what the central directory uses. Where the upstream does
// not say enough, the owner declares the plan; the result then says so:
//
//   - Claude reports only "max" for both Max 5x and Max 20x: counted as
//     5x (never oversell on a guess) unless the owner declares 20x.
//   - An unknown plan (team, business, free, empty) counts 0 seats until
//     the owner declares one.
//   - An account that has to sign in again counts 0.
package upstreamseats

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"openwises/platform/internal/nodedirectory"
)

// Account is one subscription sign-in on the gateway.
type Account struct {
	ID     string // stable, non-identifying id (hash of agent + user)
	Agent  string // claude | codex
	Label  string // agent name with a masked user, for the owner
	Plan   string // raw plan the gateway reports
	Lapsed bool   // has to sign in again
}

var agentNames = map[string]string{"claude": "Claude", "codex": "Codex"}

func mask(user string) string {
	name, domain, ok := strings.Cut(user, "@")
	if !ok {
		if len(user) <= 2 {
			return "**"
		}
		return user[:2] + "***"
	}
	if len(name) > 2 {
		name = name[:2]
	}
	return name + "***@" + domain
}

// ErrUnreadable is returned when the gateway's account list is not JSON.
var ErrUnreadable = errors.New("upstreamseats: account list unreadable")

// Parse reads `accounts --json`; agents other than claude/codex are skipped
// (API-key upstreams are budget-governed and carry no seats).
func Parse(out string) ([]Account, error) {
	var rows []struct {
		Agent  string `json:"agent"`
		User   string `json:"user"`
		Plan   string `json:"plan"`
		Lapsed string `json:"lapsed"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rows); err != nil {
		return nil, ErrUnreadable
	}
	var accts []Account
	seen := map[string]bool{}
	for _, r := range rows {
		name, ok := agentNames[r.Agent]
		if !ok {
			continue
		}
		sum := sha256.Sum256([]byte(r.Agent + "\x00" + strings.ToLower(r.User)))
		id := hex.EncodeToString(sum[:6])
		if seen[id] {
			continue
		}
		seen[id] = true
		accts = append(accts, Account{ID: id, Agent: r.Agent, Label: name + " · " + mask(r.User),
			Plan: r.Plan, Lapsed: r.Lapsed != ""})
	}
	sort.Slice(accts, func(i, j int) bool { return accts[i].Label < accts[j].Label })
	return accts, nil
}

// Source of an account's counted plan.
const (
	SourceDetected = "detected"
	SourceDeclared = "declared"
	SourceUnknown  = "unknown"
	SourceLapsed   = "lapsed"
)

// Counted is one account as counted.
type Counted struct {
	Account
	Tier      string // catalog tier key, "" when none
	TierName  string
	Seats     int64
	Source    string
	Ambiguous bool // Claude "max": 5x or 20x cannot be told apart
}

// Report is a node's seat ceiling.
type Report struct {
	Accounts []Counted
	Cap      int64
	Used     int64
	// Verified: every account was machine-detected without ambiguity.
	Verified bool
}

// TierKeys lists the catalog tiers an owner can set for an agent, as
// (key, name) pairs in catalog order.
func TierKeys(agent string) [][2]string {
	var out [][2]string
	cat := directory.DefaultSeatTiers()
	for _, k := range directory.SeatTierOrder {
		if t := cat[k]; t.Provider == agent && t.Active {
			out = append(out, [2]string{k, fmt.Sprintf("%s (%d)", t.NameEn, t.Seats)})
		}
	}
	return out
}

// validTier reports whether key is an active catalog tier of agent.
func validTier(agent, key string) bool {
	t, ok := directory.DefaultSeatTiers()[key]
	return ok && t.Provider == agent && t.Active
}

// Compute counts accounts with the owner's declarations (account id ->
// tier key) and the seats in use.
func Compute(accts []Account, declared map[string]string, used int64) Report {
	cat := directory.DefaultSeatTiers()
	rep := Report{Used: used, Verified: len(accts) > 0}
	for _, a := range accts {
		c := Counted{Account: a}
		switch key, ok := directory.TierKey(a.Agent, a.Plan); {
		case a.Lapsed:
			c.Source = SourceLapsed
		case validTier(a.Agent, declared[a.ID]):
			c.Tier, c.Source = declared[a.ID], SourceDeclared
		case ok && cat[key].Active:
			c.Tier, c.Source = key, SourceDetected
			c.Ambiguous = a.Agent == "claude" && strings.EqualFold(strings.TrimSpace(a.Plan), "max")
		default:
			c.Source = SourceUnknown
		}
		if c.Tier != "" {
			c.TierName, c.Seats = cat[c.Tier].NameEn, cat[c.Tier].Seats
		}
		if c.Source != SourceDetected || c.Ambiguous {
			rep.Verified = false
		}
		rep.Cap += c.Seats
		rep.Accounts = append(rep.Accounts, c)
	}
	return rep
}

// Line is the owner's one-line summary and, when something needs the
// owner, one warning line ("" when none).
func (r Report) Line(lang string) (line, warn string) {
	zh := strings.HasPrefix(strings.ToLower(lang), "zh")
	type group struct {
		name  string
		n     int64
		seats int64
	}
	var order []string
	groups := map[string]*group{}
	var ambiguous, declared, unknown, lapsed int
	for _, c := range r.Accounts {
		switch {
		case c.Source == SourceLapsed:
			lapsed++
		case c.Source == SourceUnknown:
			unknown++
		case c.Source == SourceDeclared:
			declared++
		case c.Ambiguous:
			ambiguous++
		}
		if c.Tier == "" {
			continue
		}
		g := groups[c.Tier]
		if g == nil {
			g = &group{name: c.TierName}
			groups[c.Tier] = g
			order = append(order, c.Tier)
		}
		g.n++
		g.seats += c.Seats
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		g := groups[k]
		parts = append(parts, fmt.Sprintf("%s ×%d = %d", g.name, g.n, g.seats))
	}
	sep := ", "
	if zh {
		sep = "，"
	}
	detail := strings.Join(parts, sep)
	switch {
	case len(r.Accounts) == 0 && zh:
		line = fmt.Sprintf("上游席位：未登录 Claude / Codex 订阅账号，可售 0 个，已用 %d 个。", r.Used)
	case len(r.Accounts) == 0:
		line = fmt.Sprintf("Upstream seats: no Claude / Codex subscription signed in, 0 to sell, %d in use.", r.Used)
	case zh:
		line = fmt.Sprintf("上游席位：最多 %d 个（%s），已用 %d 个。", r.Cap, detail, r.Used)
	default:
		line = fmt.Sprintf("Upstream seats: up to %d (%s); %d in use.", r.Cap, detail, r.Used)
	}
	if r.Used > r.Cap {
		if zh {
			line += fmt.Sprintf("超出 %d 个，请勿再售。", r.Used-r.Cap)
		} else {
			line += fmt.Sprintf(" %d over: stop selling.", r.Used-r.Cap)
		}
	}
	var w []string
	add := func(n int, en, cn string) {
		if n == 0 {
			return
		}
		if zh {
			w = append(w, fmt.Sprintf(cn, n))
		} else {
			w = append(w, fmt.Sprintf(en, n))
		}
	}
	add(ambiguous, "%d Claude Max account(s) can't be told apart as Max 5x or Ultra and are counted as Max 5x; if one is Ultra, set it below.",
		"%d 个 Claude Max 账号无法自动区分 Max 5x / Ultra，已按 Max 5x 计；如是 Ultra 请在下方设定。")
	add(unknown, "%d account(s) have a plan that can't be recognized and count 0; set the plan below.",
		"%d 个账号的套餐无法识别，未计入；请在下方设定。")
	add(declared, "%d account(s) use a plan you set, not checked against the provider.",
		"%d 个账号使用你设定的套餐，未经上游核实。")
	add(lapsed, "%d account(s) must sign in again and count 0.", "%d 个账号需要重新登录，未计入。")
	if zh {
		return line, strings.Join(w, "")
	}
	return line, strings.Join(w, " ")
}

// DeclaredKey is the kv_store key holding owner declarations (JSON object
// account id -> tier key).
const DeclaredKey = "upstream_seat_declared"

// ParseDeclared reads the stored declarations (invalid -> none).
func ParseDeclared(v string) map[string]string {
	m := map[string]string{}
	if json.Unmarshal([]byte(v), &m) != nil {
		return map[string]string{}
	}
	for k, t := range m {
		if t == legacyUltra {
			m[k] = "claude-ultra" // declared before Ultra replaced Max 20x
		}
	}
	return m
}

// legacyUltra is the old Max 20x tier key (now Ultra).
const legacyUltra = "claude-max-20x"

// Declare sets (tier != "") or clears an account's declared tier and
// returns the JSON to store; the tier must belong to the account's agent.
func Declare(stored string, acct Account, tier string) (string, error) {
	m := ParseDeclared(stored)
	if tier == "" {
		delete(m, acct.ID)
	} else {
		if tier == legacyUltra {
			tier = "claude-ultra"
		}
		if !validTier(acct.Agent, tier) {
			return "", fmt.Errorf("upstreamseats: %q is not a %s plan", tier, acct.Agent)
		}
		m[acct.ID] = tier
	}
	b, _ := json.Marshal(m)
	return string(b), nil
}

// NeedsOwner reports whether the owner may want to set this account's plan.
func (c Counted) NeedsOwner() bool {
	return c.Source == SourceUnknown || c.Source == SourceDeclared || c.Ambiguous
}
