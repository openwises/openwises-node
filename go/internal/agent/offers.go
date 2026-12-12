package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sync"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

// offers.go — issue #8: the agent reports the instance's public seat
// plans to the centre. The instance web process writes the snapshot
// (instanceweb public_offers.go, <data dir>/public-offers.json); the
// agent, which holds the instance credentials, sends it to
// POST /instance/v1/offers with its DPoP-bound access token.
//
// When: after every verified heartbeat and on a short file poll in run
// mode, but only when the plan set changed or OffersResendSeconds
// passed since the last accepted report. Failures back off
// 60 s → 3600 s. Nothing here touches the heartbeat loop's state.
//
// Privacy guard: the agent re-checks the document. Unless its
// visibility is "entrance" the set sent is [] whatever the file lists;
// every offer must carry exactly the plan fields (an unknown key, e.g.
// user data, refuses the whole document: nothing is sent).

// OffersResendSeconds is the unchanged-set refresh interval.
const OffersResendSeconds = 3600

// OffersPollSeconds is the run-mode file poll interval.
const OffersPollSeconds = 20

const maxOffersFile = 12288

// OffersSender is the transport surface (*connectivity.AgentTransport).
type OffersSender interface {
	ReportOffers(ctx context.Context, offers []any) error
}

// SeatsSender is the transport surface that also carries the seat
// report (*connectivity.AgentTransport); a sender without it reports
// the offers alone.
type SeatsSender interface {
	ReportOffersSeats(ctx context.Context, offers []any, seats map[string]any) error
}

// OffersReporter sends changed public plan sets.
type OffersReporter struct {
	Path   string
	Sender OffersSender
	Clock  func() float64

	mu         sync.Mutex
	State      string
	lastDigest string
	lastSent   float64
	failures   int
	nextTry    float64
}

type wireOffer struct {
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
	SoldOut    bool   `json:"sold_out,omitempty"`
}

type offersDoc struct {
	SchemaVersion int         `json:"schema_version"`
	Visibility    string      `json:"visibility"`
	Offers        []wireOffer `json:"offers"`
	// Seats is the node's optional seat report (counts only: active
	// users, upstream seat cap, node-local users per plan id).
	Seats *wireSeats `json:"seats"`
}

type wireSeats struct {
	Used     *int64           `json:"used"`
	Cap      *int64           `json:"cap"`
	Verified *bool            `json:"verified"`
	Plans    map[string]int64 `json:"plans"`
	// ClaudeMax is optional: the node's signed-in Claude Max accounts.
	ClaudeMax *int64 `json:"claude_max"`
}

const maxSeatCount = 1_000_000

var planKeyRe = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)

// seatsValue checks the seat report and returns the wire value (nil
// when absent).
func (w *wireSeats) value() (map[string]any, error) {
	if w == nil {
		return nil, nil
	}
	if w.Used == nil || w.Cap == nil || w.Verified == nil || w.Plans == nil || *w.Used < 0 || *w.Used > maxSeatCount ||
		*w.Cap < 0 || *w.Cap > maxSeatCount || len(w.Plans) > 20 {
		return nil, fmt.Errorf("%w: seats", errOffersSource)
	}
	plans := map[string]any{}
	for k, n := range w.Plans {
		if !planKeyRe.MatchString(k) || n < 0 || n > maxSeatCount {
			return nil, fmt.Errorf("%w: seats", errOffersSource)
		}
		plans[k] = n
	}
	out := map[string]any{"used": *w.Used, "cap": *w.Cap, "verified": *w.Verified, "plans": plans}
	if w.ClaudeMax != nil {
		if *w.ClaudeMax < 0 || *w.ClaudeMax > 1000 {
			return nil, fmt.Errorf("%w: seats", errOffersSource)
		}
		out["claude_max"] = *w.ClaudeMax
	}
	return out, nil
}

var (
	errOffersSource = errors.New("public offers document invalid")
	currencyRe      = regexp.MustCompile(`^[A-Z]{3}$`)
)

// LoadPublicOffers reads and checks the hand-off document; the result
// is the exact set to send. os.ErrNotExist passes through.
func LoadPublicOffers(path string) ([]any, error) {
	offers, _, err := LoadPublicOffersSeats(path)
	return offers, err
}

// LoadPublicOffersSeats is LoadPublicOffers plus the seat report (nil
// when the document has none or is not in entrance mode).
func LoadPublicOffersSeats(path string) ([]any, map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxOffersFile+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxOffersFile {
		return nil, nil, fmt.Errorf("%w: too large", errOffersSource)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc offersDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errOffersSource, err)
	}
	if doc.SchemaVersion != 1 || (doc.Visibility != "entrance" && doc.Visibility != "after_login") || doc.Offers == nil || len(doc.Offers) > 20 {
		return nil, nil, fmt.Errorf("%w: header", errOffersSource)
	}
	out := []any{}
	if doc.Visibility != "entrance" {
		return out, nil, nil
	}
	seats, err := doc.Seats.value()
	if err != nil {
		return nil, nil, err
	}
	for _, o := range doc.Offers {
		if o.ID < 1 || o.PlanID < 1 || o.Name == "" || o.Seats < 1 || o.PriceMinor < 0 ||
			!currencyRe.MatchString(o.Currency) || !connectivity.ValidPeriod(o.Period) {
			return nil, nil, fmt.Errorf("%w: offer %d", errOffersSource, o.ID)
		}
		m := map[string]any{
			"id": o.ID, "plan_id": o.PlanID, "name": o.Name, "name_zh": o.NameZh, "name_en": o.NameEn,
			"ai_category": o.AICategory, "seats": o.Seats, "price_minor": o.PriceMinor,
			"currency": o.Currency, "period": o.Period, "enabled": o.Enabled,
		}
		if o.SoldOut && !o.Enabled {
			m["sold_out"] = true
		}
		out = append(out, m)
	}
	return out, seats, nil
}

func (r *OffersReporter) now() float64 {
	if r.Clock != nil {
		return r.Clock()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// Report sends the current set when due. States: no_source (no file
// yet), invalid (document refused, nothing sent), unchanged, backoff,
// reported, failed.
func (r *OffersReporter) Report(ctx context.Context) error {
	if !r.mu.TryLock() {
		return nil
	}
	defer r.mu.Unlock()
	offers, seats, err := LoadPublicOffersSeats(r.Path)
	if errors.Is(err, os.ErrNotExist) {
		r.State = "no_source"
		return nil
	}
	if err != nil {
		r.State = "invalid"
		return err
	}
	canonical, _ := json.Marshal([]any{offers, seats})
	sum := sha256.Sum256(canonical)
	digest := fmt.Sprintf("%x", sum)
	now := r.now()
	if digest == r.lastDigest && now-r.lastSent < OffersResendSeconds {
		r.State = "unchanged"
		return nil
	}
	if now < r.nextTry {
		r.State = "backoff"
		return nil
	}
	send := func() error { return r.Sender.ReportOffers(ctx, offers) }
	if ss, ok := r.Sender.(SeatsSender); ok && seats != nil {
		send = func() error { return ss.ReportOffersSeats(ctx, offers, seats) }
	}
	if err := send(); err != nil {
		r.failures++
		r.nextTry = now + math.Min(3600, 60*math.Pow(2, float64(r.failures-1)))
		r.State = "failed"
		return err
	}
	r.lastDigest, r.lastSent, r.failures, r.nextTry = digest, now, 0, 0
	r.State = "reported"
	return nil
}

// CurrentState reports the last state ("" before the first attempt).
func (r *OffersReporter) CurrentState() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.State
}

// Run polls the document every OffersPollSeconds until stop closes,
// so an admin change reaches the centre within that time.
func (r *OffersReporter) Run(ctx context.Context, stop <-chan struct{}, wait WaitFunc) {
	for {
		_ = r.Report(ctx)
		if wait(stop, OffersPollSeconds) || ctx.Err() != nil {
			return
		}
	}
}
