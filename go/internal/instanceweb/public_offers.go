package instanceweb

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// public_offers.go — issue #8: the plans this instance shows publicly,
// handed to the instance agent, which reports them to the centre over
// its authenticated /instance/v1/offers channel (the web process holds
// no instance credentials).
//
// Public means exactly what the landing page shows to a signed-out
// visitor: plan display mode "entrance" (payments.plan_visibility) and
// the offer enabled. In "after_login" mode every plan is private and
// the snapshot is empty, which clears the centre's copy. Only the plan
// catalogue is read; no user, order or payment data is ever included.
//
// The snapshot is written to PublicOffersPath (0600, atomic rename) at
// start, every PublicOffersInterval, and right after an admin saves a
// plan, an offer or the display mode. The file is rewritten only when
// its bytes change.

// PublicOffer is one plan on the wire (centre instanceoffers.Offer).
type PublicOffer struct {
	ID         int64  `json:"id"`
	PlanID     int64  `json:"plan_id"`
	Name       string `json:"name"`
	NameZh     string `json:"name_zh"`
	NameEn     string `json:"name_en"`
	AICategory string `json:"ai_category"`
	Seats      int64  `json:"seats"`
	PriceMinor int64  `json:"price_minor"`
	Currency   string `json:"currency"`
	Period     string `json:"period"`
	Enabled    bool   `json:"enabled"`
	// SoldOut is set (with Enabled false) when the seat cap took the plan
	// off sale (seat_cap.go), so the centre keeps renewing existing seats.
	SoldOut bool `json:"sold_out,omitempty"`
}

// PublicOffers is the hand-off document the agent reads.
type PublicOffers struct {
	SchemaVersion int           `json:"schema_version"`
	Visibility    string        `json:"visibility"`
	Offers        []PublicOffer `json:"offers"`
	// Seats is the seat report (seat_cap.go; entrance mode only).
	Seats *PublicSeats `json:"seats,omitempty"`
}

// Centre limits (instanceoffers): the sender never builds a report the
// centre would refuse; a plan that cannot be expressed is left out.
const (
	publicOffersMax  = 20
	publicNameRunes  = 120
	publicCatRunes   = 60
	publicSeatsMax   = 10000
	publicPriceMax   = int64(1_000_000_000_000)
	publicOffersFile = "public-offers.json"
)

// DefaultPublicOffersInterval is the periodic rewrite interval.
const DefaultPublicOffersInterval = time.Minute

var publicCurrencyRe = regexp.MustCompile(`^[A-Z]{3}$`)

// DefaultPublicOffersPath is <data dir>/public-offers.json.
func DefaultPublicOffersPath(s *Settings) string { return filepath.Join(s.DataDir, publicOffersFile) }

func publicText(v any, max int) string {
	s := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, pyStr(v)))
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max]))
	}
	return s
}

// publicPeriod maps an offer's billing to month|half_year|year: a
// subscription by its interval; a one-time offer by the plan's duration
// (28-31 days = month, 180-184 = half_year, 365-366 = year). half_year
// (6 months) is the #39 follow-up. Anything else cannot be listed.
func publicPeriod(o map[string]any) (string, bool) {
	switch pyStr(o["kind"]) {
	case "subscription":
		if iv := pyStr(o["interval"]); iv == "month" || iv == "half_year" || iv == "year" {
			return iv, true
		}
	case "once":
		days, _ := toInt64(o["duration_days"])
		switch {
		case days >= 28 && days <= 31:
			return "month", true
		case days >= 180 && days <= 184:
			return "half_year", true
		case days == 365 || days == 366:
			return "year", true
		}
	}
	return "", false
}

// publicOffer converts one enabled offer row; ok=false leaves it out.
func publicOffer(o map[string]any) (PublicOffer, bool) {
	id, ok1 := toInt64(o["id"])
	planID, ok2 := toInt64(o["plan_id"])
	price, ok3 := toInt64(o["amount"])
	seats, ok4 := offerSeats(o)
	if ms, has := o["managed_seats"].(string); has {
		seats, _ = strconv.ParseInt(ms, 10, 64)
		ok4 = seats > 0
	}
	period, ok5 := publicPeriod(o)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || id < 1 || planID < 1 ||
		price < 0 || price > publicPriceMax || seats < 1 || seats > publicSeatsMax {
		return PublicOffer{}, false
	}
	currency := strings.ToUpper(strip(o["currency"]))
	if !publicCurrencyRe.MatchString(currency) {
		return PublicOffer{}, false
	}
	p := PublicOffer{
		ID: id, PlanID: planID,
		Name:       publicText(o["name"], publicNameRunes),
		NameZh:     publicText(o["name_zh"], publicNameRunes),
		NameEn:     publicText(o["name_en"], publicNameRunes),
		AICategory: publicText(o["ai_category_en"], publicCatRunes),
		Seats:      seats, PriceMinor: price, Currency: currency, Period: period,
		Enabled: truthy(o["enabled"]),
	}
	if p.AICategory == "" {
		p.AICategory = publicText(o["ai_category_zh"], publicCatRunes)
	}
	if mc, has := o["managed_category"].(string); has && mc != "" {
		p.AICategory = publicText(mc, publicCatRunes)
	}
	// An off-sale plan managed on the main site is reported too, with
	// enabled false: the centre needs its offer for manual seats, and every
	// buyer-facing page and checkout there shows or sells enabled offers only.
	if _, managed := o["managed_seats"]; p.Name == "" || (!p.Enabled && !managed) {
		return PublicOffer{}, false
	}
	return p, true
}

// PublicOffersSnapshot builds the public plan set (see the file
// comment). Offers keep the landing-page order (seats, price, id).
func (a *App) PublicOffersSnapshot(ctx context.Context) (PublicOffers, error) {
	out := PublicOffers{SchemaVersion: 1, Visibility: a.planVisibility(ctx), Offers: []PublicOffer{}}
	if out.Visibility != "entrance" {
		return out, nil
	}
	rows, err := a.enabledOffers(ctx)
	if err != nil {
		return out, err
	}
	// Marketplace phase 2: plans managed on the main site carry their
	// seats and AI category from there (node_config.go).
	managed := a.nodeManagedPlans(ctx)
	rows, err = a.withOffSaleManaged(ctx, rows, managed)
	if err != nil {
		return out, err
	}
	for _, o := range rows {
		if len(out.Offers) == publicOffersMax {
			break
		}
		if m, ok := managed[func() int64 { id, _ := toInt64(o["plan_id"]); return id }()]; ok {
			c := make(map[string]any, len(o)+2)
			for k, v := range o {
				c[k] = v
			}
			c["managed_seats"], c["managed_category"] = m[0], m[1]
			o = c
		}
		if p, ok := publicOffer(o); ok {
			out.Offers = append(out.Offers, p)
		}
	}
	if avail, known := a.availableSeats(ctx); known {
		applySeatCap(out.Offers, avail)
	}
	out.Seats = a.seatReport(ctx)
	return out, nil
}

// WritePublicOffers writes the snapshot to PublicOffersPath when it
// changed. No path configured: nothing to do.
func (a *App) WritePublicOffers(ctx context.Context) error {
	path := a.PublicOffersPath
	if path == "" {
		return nil
	}
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".public-offers-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// publicOffersChanged refreshes the hand-off file after an admin
// change; a failure is logged, never shown to the admin (the periodic
// pass retries).
func (a *App) publicOffersChanged(ctx context.Context) {
	a.familyLimitsChanged(ctx)
	if err := a.WritePublicOffers(ctx); err != nil {
		a.logf("instance: public offers: %v", err)
	}
}

// RunPublicOffers writes the snapshot now and every interval until ctx
// ends.
func RunPublicOffers(ctx context.Context, a *App, interval time.Duration) {
	a.publicOffersChanged(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.publicOffersChanged(ctx)
		}
	}
}

// withOffSaleManaged adds, for each main-site plan that has no enabled offer
// (off sale), its current offer (the one node_config last priced), so the
// centre can grant manual seats on it (owner 2026-11-20).
func (a *App) withOffSaleManaged(ctx context.Context, rows []map[string]any, managed map[int64][2]string) ([]map[string]any, error) {
	if len(managed) == 0 {
		return rows, nil
	}
	has := map[int64]bool{}
	for _, o := range rows {
		id, _ := toInt64(o["plan_id"])
		has[id] = true
	}
	all, err := a.offers(ctx)
	if err != nil {
		return rows, err
	}
	pick := map[int64]map[string]any{}
	for _, o := range all {
		id, _ := toInt64(o["plan_id"])
		if _, ok := managed[id]; !ok || has[id] || truthy(o["enabled"]) {
			continue
		}
		cur, seen := pick[id]
		if !seen {
			pick[id] = o
			continue
		}
		cu, _ := toInt64(cur["updated_at"])
		ou, _ := toInt64(o["updated_at"])
		ci, _ := toInt64(cur["id"])
		oi, _ := toInt64(o["id"])
		if ou > cu || (ou == cu && oi > ci) {
			pick[id] = o
		}
	}
	for _, o := range pick {
		rows = append(rows, o)
	}
	sortOffersBySeats(rows)
	return rows, nil
}
