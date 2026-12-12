package instanceweb

// Upstream spend per account (node 1.0.45, cap upstream_spend; centre
// go-centre-114 capacity_auto.go, docs/node-capacity-from-reality.md).
// The gateway logs every request with the account that served it and its
// cost at official API prices (`usage --csv`: provider, provider_account
// = the account label, cost_usd). The report adds, per upstream account,
// what was billed through it since its current 5-hour / weekly window
// started; the centre divides it by the used percent to learn the real
// window size. Nothing identifying leaves the node: the label is only
// matched here, the report keeps the hashed ref.
//
// A spend is left out (null) when the gateway log is not readable, when
// the window start is unknown or younger than 30 min (5h) / 12 h (week),
// or when two accounts of the same AI share a label (no safe match).

import (
	"encoding/csv"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	gwaUsageCacheFor = 5 * time.Minute
	spendMinAgeH5    = 30 * time.Minute
	spendMinAgeWeek  = 12 * time.Hour
)

// gatewayLabel is the gateway's account label (store.Account.Label):
// the alias, else the masked e-mail (first 2 characters, "…", @domain).
func gatewayLabel(user, alias string) string {
	if alias != "" {
		return alias
	}
	at := strings.LastIndexByte(user, '@')
	if at < 0 {
		r := []rune(user)
		if len(r) <= 2 {
			return user
		}
		return string(r[:2]) + "…"
	}
	local := []rune(user[:at])
	if len(local) > 2 {
		local = local[:2]
	}
	return string(local) + "…" + user[at:]
}

// usageRow is one billed gateway request.
type usageRow struct {
	at       time.Time
	provider string
	label    string
	micros   int64
}

// parseGatewayUsage reads `usage --csv` (ok=false: not readable).
func parseGatewayUsage(out string) ([]usageRow, bool) {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil || len(recs) == 0 {
		return nil, false
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[h] = i
	}
	for _, k := range []string{"time", "provider", "provider_account", "cost_usd"} {
		if _, ok := col[k]; !ok {
			return nil, false
		}
	}
	var rows []usageRow
	for _, rec := range recs[1:] {
		get := func(k string) string {
			if i := col[k]; i < len(rec) {
				return rec[i]
			}
			return ""
		}
		cost, err := strconv.ParseFloat(get("cost_usd"), 64)
		if err != nil || cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
			continue
		}
		at, err := time.Parse(time.RFC3339, get("time"))
		if err != nil {
			continue
		}
		rows = append(rows, usageRow{at: at, provider: get("provider"), label: get("provider_account"), micros: int64(math.Round(cost * 1e6))})
	}
	return rows, true
}

// usageCSV returns the gateway's last 7 days of usage (cached).
func (s *gwaSeatSource) usageCSV() (string, bool) {
	if s.usage == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usageAt.IsZero() || time.Since(s.usageAt) > gwaUsageCacheFor {
		out, err := s.usage()
		s.usageOut, s.usageOK, s.usageAt = out, err == nil, time.Now()
	}
	return s.usageOut, s.usageOK
}

// spendSince sums the billed micros of agent/label since start (nil when
// the start is unknown or too recent, or no usage log).
func spendSince(rows []usageRow, ok bool, agent, label string, start, now time.Time, minAge time.Duration) *int64 {
	if !ok || start.IsZero() || now.Sub(start) < minAge {
		return nil
	}
	var sum int64
	for _, r := range rows {
		if r.provider == agent && r.label == label && !r.at.Before(start) && !r.at.After(now) {
			sum += r.micros
		}
	}
	return &sum
}
