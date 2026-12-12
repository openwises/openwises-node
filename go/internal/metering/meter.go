package metering

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"openwises/platform/internal/familylimits"
)

// Mode is how the meter acts.
type Mode int

const (
	// ModeOff: nothing is metered (the proxy behaves as before).
	ModeOff Mode = iota
	// ModeShadow: every request is metered and recorded; nothing is refused
	// or cut. For checking numbers against the native gateway first.
	ModeShadow
	// ModeEnforce: requests over a dollar limit are refused, streams that
	// reach a limit are cut.
	ModeEnforce
)

// ParseMode reads MODPROXY_METER: off (default), shadow or enforce.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "off":
		return ModeOff, nil
	case "shadow":
		return ModeShadow, nil
	case "enforce":
		return ModeEnforce, nil
	}
	return ModeOff, fmt.Errorf("metering: MODPROXY_METER must be off, shadow or enforce")
}

func (m Mode) String() string {
	switch m {
	case ModeShadow:
		return "shadow"
	case ModeEnforce:
		return "enforce"
	}
	return "off"
}

// Window is one dollar limit: spend over the trailing Span may not exceed
// Cap micro-dollars.
type Window struct {
	Period string // 5h | day | week | month
	Span   time.Duration
	Cap    int64
}

// Periods are the plan limit columns, shortest first; "month" is 30 days,
// as in the gateway limit arguments.
var Periods = []struct {
	Name, Column string
	Span         time.Duration
}{
	{"5h", "win5h_cost", 5 * time.Hour},
	{"day", "day_cost", 24 * time.Hour},
	{"week", "week_cost", 7 * 24 * time.Hour},
	{"month", "month_cost", 30 * 24 * time.Hour},
}

// LimitSource returns a user's dollar limits (none = unlimited).
type LimitSource interface {
	Limits(ctx context.Context, uid int64) ([]Window, error)
}

// DBLimits reads the effective limits from the platform users/plans tables
// (users.effective_limits: a user's own non-zero value wins over the plan's).
type DBLimits struct{ DB *sql.DB }

// Limits implements LimitSource.
func (d DBLimits) Limits(ctx context.Context, uid int64) ([]Window, error) {
	cols := make([]string, 0, 2*len(Periods))
	for _, p := range Periods {
		cols = append(cols, "u."+p.Column, "p."+p.Column)
	}
	vals := make([]sql.NullFloat64, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	err := d.DB.QueryRowContext(ctx, "SELECT "+strings.Join(cols, ",")+
		" FROM users u LEFT JOIN plans p ON p.id=u.plan_id WHERE u.id=?", uid).Scan(ptrs...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Window
	for i, p := range Periods {
		v := vals[2*i]
		if !v.Valid || v.Float64 == 0 {
			v = vals[2*i+1]
		}
		if !v.Valid || v.Float64 <= 0 || math.IsNaN(v.Float64) || math.IsInf(v.Float64, 0) || v.Float64 > 1e9 {
			continue
		}
		out = append(out, Window{Period: p.Name, Span: p.Span, Cap: int64(math.Round(v.Float64 * 1e6))})
	}
	return out, nil
}

// Meter meters requests of all users of one instance.
type Meter struct {
	Mode   Mode
	Prices *PriceTable
	Ledger Ledger
	Limits LimitSource
	Now    func() time.Time
	Logf   func(format string, args ...any)
	// Family gives per-AI-family allowances (nil: none).
	Family FamilyLimitSource
	// PricesPath, when set, is re-read whenever it changes (MODPROXY_PRICES).
	PricesPath string

	pwatch fileWatch
	mu     sync.Mutex
	users  map[int64]*userState
	seq    atomic.Int64
}

type userState struct {
	runs         map[*Run]struct{}
	committed    int64            // spend recorded by this process since start
	famCommitted map[string]int64 // the same per AI family
}

// New builds a meter over the platform database.
func New(mode Mode, db *sql.DB, prices *PriceTable) *Meter {
	if prices == nil {
		prices = DefaultPrices()
	}
	return &Meter{Mode: mode, Prices: prices, Ledger: Ledger{DB: db}, Limits: DBLimits{DB: db}}
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Meter) logf(f string, a ...any) {
	if m.Logf != nil {
		m.Logf(f, a...)
	}
}

func (m *Meter) user(uid int64) *userState {
	if m.users == nil {
		m.users = map[int64]*userState{}
	}
	u := m.users[uid]
	if u == nil {
		u = &userState{runs: map[*Run]struct{}{}, famCommitted: map[string]int64{}}
		m.users[uid] = u
	}
	return u
}

// runningLocked is the in-flight cost of uid's runs other than skip.
func (m *Meter) runningLocked(uid int64, skip *Run) int64 {
	var sum int64
	for r := range m.user(uid).runs {
		if r != skip {
			sum += r.running
		}
	}
	return sum
}

// Refusal is a request the meter will not let through.
type Refusal struct {
	Status     int
	Type       string
	Message    string
	RetryAfter int // seconds, 0 = not given
	// Family and Window name the allowance that refused (family limits:
	// "claude"/"codex" and "h5"/"week"/"d30"; dollar limits: Window only).
	Family, Window string
}

// FormatUSD renders micro-dollars as dollars with cents; up rounds a
// partial cent up (spend shown is never less than recorded).
func FormatUSD(micros int64, up bool) string {
	neg := micros < 0
	if neg {
		micros = -micros
	}
	cents := micros / 10_000
	if micros%10_000 != 0 && up != neg {
		cents++
	}
	s := fmt.Sprintf("$%d.%02d", cents/100, cents%100)
	if neg && cents != 0 {
		s = "-" + s
	}
	return s
}

var periodText = map[string][2]string{
	"5h":    {"per 5 hours", "每 5 小时"},
	"day":   {"per day", "每天"},
	"week":  {"per week", "每周"},
	"month": {"per 30 days", "每 30 天"},
}

func limitMessage(w Window) string {
	pt := periodText[w.Period]
	cap := FormatUSD(w.Cap, false)
	return "Usage limit reached: your plan allows " + cap + " " + pt[0] +
		" and it is used up. It frees up as older usage leaves the window. / 已达到用量上限：您的套餐" +
		pt[1] + "可用 " + cap + "，现已用完；较早的用量移出统计时段后会自动恢复。"
}

// UnpricedMessage is the refusal for a model with no price while a dollar
// limit applies.
const UnpricedMessage = "This model has no price set on this server, so it cannot be used with a spending limit. " +
	"Please ask the server owner to add its price. / 此服务器尚未给该模型设定价格，有消费额度的账号暂不能使用；请联系服务器管理员补充价格。"

// UnavailableMessage is the refusal when limits cannot be checked.
const UnavailableMessage = "Usage could not be checked right now. Please retry shortly. / 暂时无法核对用量，请稍后重试。"

type winState struct {
	Window
	spent  int64 // ledger spend in the window at Begin
	oldest time.Time
}

// Run is one metered request.
type Run struct {
	m          *Meter
	uid        int64
	requested  string
	windows    []winState
	committed0 int64
	inputEst   int64
	started    time.Time

	stream    bool
	status    int
	headerID  string
	st        streamState
	body      []byte
	bodyFull  bool
	running   int64 // guarded by m.mu
	cut       bool
	finished  bool
	estimated bool

	family        string
	famWindows    []famWin
	famCommitted0 int64
}

const maxMeteredBody = 16 << 20

// Begin admits a request of uid for model with the given request body, or
// refuses it (enforce mode only). Requests without a model are not metered
// (nil, nil).
func (m *Meter) Begin(ctx context.Context, uid int64, model string, body []byte) (*Run, *Refusal) {
	if m == nil || m.Mode == ModeOff || model == "" {
		return nil, nil
	}
	enforce := m.Mode == ModeEnforce
	now := m.now()
	price, priced := m.pricesTable().Lookup(model)
	windows, err := m.Limits.Limits(ctx, uid)
	if err != nil {
		m.logf("metering: limits unavailable for user %d: %v", uid, err)
		if enforce {
			return nil, &Refusal{Status: 503, Type: "service_unavailable", Message: UnavailableMessage, RetryAfter: 5}
		}
		windows = nil
	}
	r := &Run{m: m, uid: uid, requested: model, inputEst: EstimateTokens(int64(len(body))), started: now}
	// Snapshot this process's commits before reading the ledger: a request
	// finishing in between is then counted twice (safe), never zero times.
	m.mu.Lock()
	r.committed0 = m.user(uid).committed
	m.mu.Unlock()
	for _, w := range windows {
		spent, oldest, err := m.Ledger.Spent(ctx, uid, now.Add(-w.Span))
		if err != nil {
			m.logf("metering: ledger unavailable: %v", err)
			if enforce {
				return nil, &Refusal{Status: 503, Type: "service_unavailable", Message: UnavailableMessage, RetryAfter: 5}
			}
			continue
		}
		r.windows = append(r.windows, winState{w, spent, oldest})
	}
	if len(r.windows) > 0 && !priced {
		m.logf("metering: no price for model %q (user %d has a dollar limit)", model, uid)
		if enforce {
			return nil, &Refusal{Status: 403, Type: "permission_error", Message: UnpricedMessage}
		}
	}
	// The cheapest the prompt can possibly be (all of it a cache hit):
	// refusing on this never refuses a request that would fit.
	floor := minI(price.Input, price.CacheRead)
	lower := Price{Input: floor}.Cost(Usage{Input: r.inputEst})
	// Per-AI-family allowances (5-hour / weekly blocks): only this
	// family is refused.
	r.family = familylimits.FamilyOf(model)
	if ref, err := m.beginFamily(ctx, r, lower); err != nil {
		m.logf("metering: family allowances unavailable for user %d: %v", uid, err)
		if enforce {
			return nil, &Refusal{Status: 503, Type: "service_unavailable", Message: UnavailableMessage, RetryAfter: 5}
		}
		r.famWindows = nil
	} else if ref != nil {
		return nil, ref
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	us := m.user(uid)
	others := m.runningLocked(uid, nil) + us.committed - r.committed0
	for _, w := range r.windows {
		if w.spent+others+lower >= w.Cap {
			m.logf("metering: user %d over %s limit (%s of %s)", uid, w.Period,
				FormatUSD(w.spent+others, true), FormatUSD(w.Cap, false))
			if enforce {
				ref := &Refusal{Status: 429, Type: "usage_limit_reached", Message: limitMessage(w.Window), Window: w.Period}
				if !w.oldest.IsZero() {
					if s := int(w.oldest.Add(w.Span).Sub(now) / time.Second); s > 0 {
						ref.RetryAfter = s + 1
					}
				}
				return nil, ref
			}
		}
	}
	us.runs[r] = struct{}{}
	return r, nil
}

func minI(a, b int64) int64 {
	if b > 0 && (a == 0 || b < a) {
		return b
	}
	return a
}

// Response tells the run what the upstream answered.
// NoUpstream is the refusal for a Claude/Codex call the node gateway
// answered with "unknown model" because no account of the family is on
// (1.0.18): a 429 with the node's weekly allowance wording, dated from the
// node-wide pause when there is one. nil for other models.
func (r *Run) NoUpstream() *Refusal {
	if r == nil || r.family == "" {
		return nil
	}
	ref := &Refusal{Status: 429, Type: "node_paused", Message: ExhaustedNoDateMessage, RetryAfter: 3600, Family: r.family, Window: "upstream_week"}
	if r.m != nil {
		if fp, ok := r.m.Family.(FamilyPauser); ok {
			now := r.m.now()
			if p, paused := fp.FamilyPaused(r.family, now); paused && p.Until > now.Unix() && !p.NoDate {
				until := time.Unix(p.Until, 0)
				ref.Message = ExhaustedMessage(until)
				ref.RetryAfter = int(until.Sub(now)/time.Second) + 1
			}
		}
	}
	return ref
}

func (r *Run) Response(status int, h http.Header) {
	if r == nil {
		return
	}
	r.status = status
	ct := strings.ToLower(h.Get("Content-Type"))
	r.stream = strings.HasPrefix(ct, "text/event-stream")
	for _, k := range []string{"Request-Id", "X-Request-Id", "Openai-Request-Id"} {
		if v := strings.TrimSpace(h.Get(k)); v != "" && len(v) <= 200 {
			r.headerID = v
			break
		}
	}
}

func (r *Run) price() (Price, string, bool) {
	if r.st.model != "" {
		if p, ok := r.m.pricesTable().Lookup(r.st.model); ok {
			return p, r.st.model, true
		}
	}
	p, ok := r.m.pricesTable().Lookup(r.requested)
	return p, r.requested, ok
}

// Cut is a stream stopped by a dollar limit.
type Cut struct {
	Window  Window
	Message string
}

// Observe feeds response bytes already relayed to the client. For a stream
// in enforce mode it returns a Cut once the user's spend (recorded, other
// in-flight requests and this one so far) passes a limit; the caller must
// stop relaying and close the upstream.
func (r *Run) Observe(p []byte) *Cut {
	if r == nil || r.finished || r.cut {
		return nil
	}
	if !r.stream {
		if !r.bodyFull {
			if len(r.body)+len(p) > maxMeteredBody {
				r.bodyFull = true
			} else {
				r.body = append(r.body, p...)
			}
		}
		return nil
	}
	if !r.st.feed(p) {
		return nil
	}
	u, _ := r.st.current(r.inputEst)
	price, _, _ := r.price()
	cost := price.Cost(u)
	m := r.m
	m.mu.Lock()
	defer m.mu.Unlock()
	r.running = cost
	if m.Mode != ModeEnforce {
		return nil
	}
	us := m.user(r.uid)
	total := us.committed - r.committed0 + m.runningLocked(r.uid, nil)
	for _, w := range r.windows {
		if w.spent+total > w.Cap {
			r.cut = true
			m.logf("metering: user %d stream cut at %s limit", r.uid, w.Period)
			return &Cut{Window: w.Window, Message: limitMessage(w.Window)}
		}
	}
	return m.observeFamilyLocked(r)
}

// Pending is the number of stream bytes received after the last complete
// event (0 for a non-stream response).
func (r *Run) Pending() int {
	if r == nil || !r.stream {
		return 0
	}
	return len(r.st.buf)
}

// Finish records the request. outcome is one of the Outcome constants; a
// run that was cut records OutcomeCut whatever the caller passes.
func (r *Run) Finish(ctx context.Context, outcome string) Entry {
	if r == nil || r.finished {
		return Entry{}
	}
	r.finished = true
	m := r.m
	var u Usage
	var id, served string
	final := true
	switch {
	case r.stream:
		u, r.estimated = r.st.current(r.inputEst)
		final = !r.estimated
		id = r.st.id
	case r.status >= 400 || r.status == 0:
		// errors carry no usage; the upstream does not bill them
		var ok bool
		if u, id, served, ok = ParseResponse(r.body); !ok {
			u = Usage{}
		}
	default:
		var ok bool
		u, id, served, ok = ParseResponse(r.body)
		if !ok {
			final = false
			if r.status == 0 || outcome != OutcomeComplete {
				u = Usage{Input: r.inputEst}
			}
		}
	}
	if served != "" {
		r.st.model = served
	}
	if r.cut {
		outcome = OutcomeCut
	}
	price, model, priced := r.price()
	cost := price.Cost(u)
	if !priced {
		cost, final = 0, false
		if u.Tokens() > 0 {
			outcome = "unpriced"
			m.logf("metering: no price for model %q; %d tokens recorded without cost", model, u.Tokens())
		}
	}
	if id == "" {
		id = r.headerID
	}
	if id == "" {
		id = fmt.Sprintf("local-%d-%d", r.started.UnixNano(), m.seq.Add(1))
	}
	e := Entry{RequestID: id, UserID: r.uid, Model: model, Usage: u, Cost: cost, Final: final,
		Outcome: outcome, Status: r.status, At: r.started}
	delta, err := m.Ledger.Record(context.WithoutCancel(ctx), e)
	if err != nil {
		m.logf("metering: record failed: %v", err)
		delta = cost // still count it in this process
	}
	m.mu.Lock()
	us := m.user(r.uid)
	us.committed += delta
	if r.family != "" {
		us.famCommitted[r.family] += delta
	}
	delete(us.runs, r)
	m.mu.Unlock()
	return e
}

// WindowUsage is one window of a user's spend, for display.
type WindowUsage struct {
	Period    string `json:"period"`
	Spent     int64  `json:"spent_micros"`
	Cap       int64  `json:"limit_micros"` // 0 = no limit
	Remaining int64  `json:"remaining_micros"`
}

// Usage reports a user's spend per limit window (in-flight requests
// included); without limits it reports the last 30 days.
func (m *Meter) Usage(ctx context.Context, uid int64) ([]WindowUsage, error) {
	windows, err := m.Limits.Limits(ctx, uid)
	if err != nil {
		return nil, err
	}
	if len(windows) == 0 {
		windows = []Window{{Period: "month", Span: 30 * 24 * time.Hour}}
	}
	now := m.now()
	m.mu.Lock()
	running := m.runningLocked(uid, nil)
	m.mu.Unlock()
	out := make([]WindowUsage, 0, len(windows))
	for _, w := range windows {
		spent, _, err := m.Ledger.Spent(ctx, uid, now.Add(-w.Span))
		if err != nil {
			return nil, err
		}
		wu := WindowUsage{Period: w.Period, Spent: spent + running, Cap: w.Cap}
		if w.Cap > 0 {
			wu.Remaining = max(w.Cap-wu.Spent, 0)
		}
		out = append(out, wu)
	}
	return out, nil
}

var windowLabel = map[string][2]string{
	"5h":    {"Last 5 hours", "近 5 小时"},
	"day":   {"Last 24 hours", "近 24 小时"},
	"week":  {"Last 7 days", "近 7 天"},
	"month": {"Last 30 days", "近 30 天"},
}

// Text is the one-line display of w: spend rounded up, what is left
// rounded down, so the line never promises more than there is.
func (w WindowUsage) Text(lang string) string {
	l := windowLabel[w.Period]
	spent := FormatUSD(w.Spent, true)
	zh := strings.HasPrefix(strings.ToLower(lang), "zh")
	if w.Cap <= 0 {
		if zh {
			return l[1] + "：已用 " + spent + "（无额度上限）"
		}
		return l[0] + ": " + spent + " used (no limit)"
	}
	capS, left := FormatUSD(w.Cap, false), FormatUSD(w.Remaining, false)
	if zh {
		return l[1] + "：已用 " + spent + " / " + capS + "，剩余 " + left
	}
	return l[0] + ": " + spent + " of " + capS + " used, " + left + " left"
}

// RetryAfterHeader renders a Refusal's Retry-After value ("" when none).
func (f *Refusal) RetryAfterHeader() string {
	if f == nil || f.RetryAfter <= 0 {
		return ""
	}
	return strconv.Itoa(f.RetryAfter)
}
