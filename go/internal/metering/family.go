package metering

// Per-AI-family allowances (owner 2026-11-11, marketplace phase 2): each
// plan has a separate per-seat limit per AI family (Claude, Codex) for a
// 5-hour and a weekly window. The windows follow the upstream
// subscriptions: a block starts at the user's first request of that
// family after the previous block ended and lasts 5 hours (or 7 days).
// When a family's block is used up only that family is refused (or its
// running stream cut); other families keep working.
//
// Allowances come from the limits file the instance web writes
// (MODPROXY_LIMITS, internal/familylimits), re-read when it changes.
// Block starts are kept in metering_family_windows; spend is the ledger's
// cost of the family's models since the block start.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/familylimits"
)

// FamilySchema keeps the start of each user's current block per family
// and window (added to Schema).
var FamilySchema = []string{
	`CREATE TABLE IF NOT EXISTS metering_family_windows (
    user_id INTEGER NOT NULL,
    family TEXT NOT NULL,
    window TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    PRIMARY KEY(user_id, family, window))`,
}

func init() { Schema = append(Schema, FamilySchema...) }

// FamilySpan is the length of a family window.
func FamilySpan(window string) time.Duration {
	switch window {
	case familylimits.H5:
		return 5 * time.Hour
	case familylimits.D30:
		return 30 * 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// FamilyLimitSource returns a user's per-family allowances (none = no
// family limit).
type FamilyLimitSource interface {
	FamilyLimits(ctx context.Context, uid int64) (map[string]familylimits.Allowance, error)
}

// FamilyPauser is optionally implemented by a FamilyLimitSource: a family
// paused on the whole node (1.0.15 upstream weekly stop line).
type FamilyPauser interface {
	FamilyPaused(family string, now time.Time) (familylimits.Pause, bool)
}

// PausedMessage is the refusal while a family is paused node-wide
// (wording agreed with the centre, 2026-11-22).
func PausedMessage(until time.Time) string {
	if !until.After(time.Now()) {
		return PausedNoDateMessage // 1.0.27: never a resume time in the past
	}
	at := resumeLabel(until)
	return "This node's weekly upstream allowance is nearly used up; paused until " + at + ". / 节点本周总额度已接近上限，已暂停，" + zhResume(at) + "恢复。"
}

// ExhaustedMessage is the refusal when the node's upstream accounts of a
// family are used up or switched off by the weekly guard (1.0.18): never a
// model-not-found error.
func ExhaustedMessage(until time.Time) string {
	if !until.After(time.Now()) {
		return ExhaustedNoDateMessage
	}
	at := resumeLabel(until)
	return "This node's weekly upstream allowance is used up; it resumes " + at + ". / 节点本周总额度已用完，" + zhResume(at) + "恢复。"
}

// PausedNoDateMessage is PausedMessage when no resume time is known (1.0.27).
const PausedNoDateMessage = "This node's weekly upstream allowance is nearly used up; paused, please try again later. / 节点本周总额度已接近上限，已暂停，请稍后再试。"

// ExhaustedNoDateMessage is ExhaustedMessage when no reset time is known.
const ExhaustedNoDateMessage = "This node's weekly upstream allowance is used up; please try again later. / 节点本周总额度已用完，请稍后再试。"

// zhResume turns "01-02 15:04 (UTC+7)" into "01-02 15:04（UTC+7）".
func zhResume(at string) string {
	return strings.Replace(strings.Replace(at, " (", "（", 1), ")", "）", 1)
}

// resumeLabel renders the local resume time: "15:04 (UTC+7)", with the
// date first when it is more than 20 hours away.
func resumeLabel(until time.Time) string {
	l := until.Local()
	hm := l.Format("15:04")
	_, off := l.Zone()
	zone := fmt.Sprintf("UTC%+d", off/3600)
	if off%3600 != 0 {
		m := off % 3600
		if m < 0 {
			m = -m
		}
		zone = fmt.Sprintf("UTC%+d:%02d", off/3600, m/60)
	}
	day := ""
	if d := l.Sub(time.Now()); d > 20*time.Hour {
		day = l.Format("01-02 ")
	}
	return day + hm + " (" + zone + ")"
}

// fileWatch re-reads a file when its modification time or size changes,
// checking at most every watchEvery.
type fileWatch struct {
	path    string
	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	size    int64
	loaded  bool
	missing bool
}

const watchEvery = 2 * time.Second

// changed reports whether the file should be (re)loaded now; missing
// reports that it does not exist (any more).
func (w *fileWatch) changed(now time.Time) (changed, missing bool) {
	if !w.checked.IsZero() && now.Sub(w.checked) < watchEvery && now.After(w.checked) {
		return false, w.missing
	}
	w.checked = now
	st, err := os.Stat(w.path)
	if err != nil {
		if w.missing {
			return false, true
		}
		w.missing, w.loaded = true, false
		return true, true
	}
	w.missing = false
	if w.loaded && st.ModTime().Equal(w.mod) && st.Size() == w.size {
		return false, false
	}
	w.mod, w.size, w.loaded = st.ModTime(), st.Size(), true
	return true, false
}

// FileFamilyLimits reads the limits file (plan id -> allowances) and the
// user's plan from the platform database.
type FileFamilyLimits struct {
	DB   *sql.DB
	Path string
	Now  func() time.Time
	Logf func(string, ...any)

	watch  fileWatch
	plans  map[int64]map[string]familylimits.Allowance
	paused map[string]familylimits.Pause
}

// FamilyPaused implements FamilyPauser (the limits file "paused" entries;
// an entry whose time has passed no longer applies).
func (f *FileFamilyLimits) FamilyPaused(family string, now time.Time) (familylimits.Pause, bool) {
	f.load(now)
	f.watch.mu.Lock()
	defer f.watch.mu.Unlock()
	p, ok := f.paused[family]
	return p, ok && p.Until > now.Unix()
}

// load re-reads the limits file when it changed.
func (f *FileFamilyLimits) load(now time.Time) {
	f.watch.mu.Lock()
	defer f.watch.mu.Unlock()
	f.watch.path = f.Path
	if ch, missing := f.watch.changed(now); ch {
		if missing {
			f.plans, f.paused = nil, nil
		} else if b, err := os.ReadFile(f.Path); err != nil {
			f.watch.loaded = false
		} else if p, paused, err := familylimits.ParseFile(b); err != nil {
			if f.Logf != nil {
				f.Logf("metering: limits file %s invalid, previous limits kept: %v", f.Path, err)
			}
		} else {
			f.plans, f.paused = p, paused
		}
	}
}

// FamilyLimits implements FamilyLimitSource.
func (f *FileFamilyLimits) FamilyLimits(ctx context.Context, uid int64) (map[string]familylimits.Allowance, error) {
	now := time.Now()
	if f.Now != nil {
		now = f.Now()
	}
	f.load(now)
	f.watch.mu.Lock()
	plans := f.plans
	f.watch.mu.Unlock()
	if len(plans) == 0 {
		return nil, nil
	}
	var pid sql.NullInt64
	err := f.DB.QueryRowContext(ctx, `SELECT plan_id FROM users WHERE id=?`, uid).Scan(&pid)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !pid.Valid) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return plans[pid.Int64], nil
}

// StaticFamilyLimits is a fixed table (tests, embedding).
type StaticFamilyLimits map[int64]map[string]familylimits.Allowance

// FamilyLimits implements FamilyLimitSource (keyed by user id).
func (s StaticFamilyLimits) FamilyLimits(_ context.Context, uid int64) (map[string]familylimits.Allowance, error) {
	return s[uid], nil
}

func missingTable(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table")
}

// familyBlock is the user's current block of family/window at now: its
// start and whether it is still running.
func familyBlock(ctx context.Context, db *sql.DB, uid int64, family, window string, now time.Time) (time.Time, bool, error) {
	if window == familylimits.D30 {
		// rolling: always running, from 30 days ago
		return now.Add(-FamilySpan(window)), true, nil
	}
	var at int64
	err := db.QueryRowContext(ctx, `SELECT started_at FROM metering_family_windows WHERE user_id=? AND family=? AND window=?`,
		uid, family, window).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) || missingTable(err) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	start := time.Unix(at, 0)
	return start, now.Before(start.Add(FamilySpan(window))), nil
}

// FamilySpent is the user's recorded spend on family's models since
// since (micro-dollars).
func (l Ledger) FamilySpent(ctx context.Context, uid int64, family string, since time.Time) (int64, error) {
	rows, err := l.DB.QueryContext(ctx, `SELECT model, cost_micros FROM metering_ledger
WHERE user_id=? AND created_at>=? AND cost_micros>0`, uid, since.Unix())
	if missingTable(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var sum int64
	for rows.Next() {
		var model string
		var cost int64
		if err := rows.Scan(&model, &cost); err != nil {
			return 0, err
		}
		if familylimits.FamilyOf(model) == family {
			sum += cost
		}
	}
	return sum, rows.Err()
}

// FamilyOldest is the time of the user's oldest charge on family's
// models since since (ok false: none).
func (l Ledger) FamilyOldest(ctx context.Context, uid int64, family string, since time.Time) (time.Time, bool, error) {
	rows, err := l.DB.QueryContext(ctx, `SELECT model, created_at FROM metering_ledger
WHERE user_id=? AND created_at>=? AND cost_micros>0 ORDER BY created_at`, uid, since.Unix())
	if missingTable(err) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var model string
		var at int64
		if err := rows.Scan(&model, &at); err != nil {
			return time.Time{}, false, err
		}
		if familylimits.FamilyOf(model) == family {
			return time.Unix(at, 0), true, nil
		}
	}
	return time.Time{}, false, rows.Err()
}

func startBlock(ctx context.Context, db *sql.DB, uid int64, family, window string, at time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO metering_family_windows(user_id,family,window,started_at) VALUES(?,?,?,?)
ON CONFLICT(user_id,family,window) DO UPDATE SET started_at=excluded.started_at`, uid, family, window, at.Unix())
	return err
}

// aboutText renders d as "about 2 hours" / "约 2 小时" (rounded up).
func aboutText(d time.Duration) (string, string) {
	ceil := func(unit time.Duration) int64 {
		n := int64((d + unit - 1) / unit)
		if n < 1 {
			n = 1
		}
		return n
	}
	plural := func(n int64, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.FormatInt(n, 10) + " " + many
	}
	switch {
	case d < time.Hour:
		n := ceil(time.Minute)
		return "about " + plural(n, "minute", "minutes"), strconv.FormatInt(n, 10) + " 分钟"
	case d < 48*time.Hour:
		n := ceil(time.Hour)
		return "about " + plural(n, "hour", "hours"), strconv.FormatInt(n, 10) + " 小时"
	}
	n := ceil(24 * time.Hour)
	return "about " + plural(n, "day", "days"), strconv.FormatInt(n, 10) + " 天"
}

// FamilyMessage is the refusal / cut text when family's window is used
// up and resets in resetIn (English / Chinese, as the other refusals).
func FamilyMessage(family, window string, resetIn time.Duration) string {
	name := familylimits.FamilyName(family)
	en, zh := aboutText(resetIn)
	if window == familylimits.H5 {
		return name + "'s 5-hour allowance is used up; it resets in " + en + ". / " + name + " 本 5 小时额度已用完，约 " + zh + "后恢复。"
	}
	if window == familylimits.D30 {
		return name + "'s 30-day allowance is used up; part of it frees up in " + en + ". / " + name + " 近 30 天额度已用完，约 " + zh + "后释放部分额度。"
	}
	return name + "'s weekly allowance is used up; it resets in " + en + ". / " + name + " 本周额度已用完，约 " + zh + "后恢复。"
}

// famWin is one family window of a run.
type famWin struct {
	family, window string
	span           time.Duration
	cap, spent     int64
	start          time.Time
}

func (w famWin) resetIn(now time.Time) time.Duration {
	if d := w.start.Add(w.span).Sub(now); d > 0 {
		return d
	}
	return w.span
}

// FamilyWindowUsage is one family window of a user, for display.
type FamilyWindowUsage struct {
	Family   string    `json:"family"`
	Window   string    `json:"window"`
	Spent    int64     `json:"spent_micros"`
	Cap      int64     `json:"limit_micros"`
	ResetsAt time.Time `json:"resets_at"` // zero: no block running
}

// Percent is the share used, 0..100 (rounded down; 100 when used up).
func (u FamilyWindowUsage) Percent() int {
	if u.Cap <= 0 || u.Spent <= 0 {
		return 0
	}
	if u.Spent >= u.Cap {
		return 100
	}
	// Any spend shows: a non-zero amount never reads as 0% (owner
	// 2026-11-20; the wire carries whole percent, so it shows as 1%).
	if p := int(u.Spent * 100 / u.Cap); p > 0 {
		return p
	}
	return 1
}

// FamilyUsageDB reports a user's family windows from the database only
// (no in-flight requests): used by the instance web for buyers' usage.
func FamilyUsageDB(ctx context.Context, db *sql.DB, uid int64, caps map[string]familylimits.Allowance, now time.Time) ([]FamilyWindowUsage, error) {
	out := []FamilyWindowUsage{}
	for _, f := range familylimits.Families {
		a, ok := caps[f]
		if !ok {
			continue
		}
		for _, w := range familylimits.Windows {
			c := a.Get(w)
			if c <= 0 {
				continue
			}
			u := FamilyWindowUsage{Family: f, Window: w, Cap: c}
			start, active, err := familyBlock(ctx, db, uid, f, w, now)
			if err != nil {
				return nil, err
			}
			if active {
				if u.Spent, err = (Ledger{DB: db}).FamilySpent(ctx, uid, f, start); err != nil {
					return nil, err
				}
				u.ResetsAt = start.Add(FamilySpan(w))
				if w == familylimits.D30 {
					u.ResetsAt = time.Time{}
					if oldest, ok, err := (Ledger{DB: db}).FamilyOldest(ctx, uid, f, start); err != nil {
						return nil, err
					} else if ok {
						u.ResetsAt = oldest.Add(FamilySpan(w))
					}
				}
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// FamilyUsage is FamilyUsageDB for the meter's own user, with the
// in-flight requests of each family.
func (m *Meter) FamilyUsage(ctx context.Context, uid int64) ([]FamilyWindowUsage, error) {
	if m.Family == nil {
		return []FamilyWindowUsage{}, nil
	}
	caps, err := m.Family.FamilyLimits(ctx, uid)
	if err != nil {
		return nil, err
	}
	out, err := FamilyUsageDB(ctx, m.Ledger.DB, uid, caps, m.now())
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	for i := range out {
		out[i].Spent += m.runningFamilyLocked(uid, out[i].Family, nil)
	}
	m.mu.Unlock()
	return out, nil
}

// runningFamilyLocked is the in-flight cost of uid's runs of family.
func (m *Meter) runningFamilyLocked(uid int64, family string, skip *Run) int64 {
	var sum int64
	for r := range m.user(uid).runs {
		if r != skip && r.family == family {
			sum += r.running
		}
	}
	return sum
}

// beginFamily checks family windows for a new run (caller holds no
// lock). It returns the refusal message and retry seconds when a window
// is used up.
func (m *Meter) beginFamily(ctx context.Context, r *Run, lower int64) (*Refusal, error) {
	if m.Family == nil || r.family == "" {
		return nil, nil
	}
	if fp, ok := m.Family.(FamilyPauser); ok {
		now := m.now()
		if p, paused := fp.FamilyPaused(r.family, now); paused {
			until := time.Unix(p.Until, 0)
			m.logf("metering: user %d refused: %s paused node-wide at %d%% until %s", r.uid, r.family, p.Pct, until.Format(time.RFC3339))
			if m.Mode == ModeEnforce {
				msg := PausedMessage(until)
				if p.Pct >= 100 {
					msg = ExhaustedMessage(until)
				}
				if p.NoDate {
					msg = PausedNoDateMessage
					if p.Pct >= 100 {
						msg = ExhaustedNoDateMessage
					}
				}
				ref := &Refusal{Status: 429, Type: "node_paused", Message: msg, Family: r.family, Window: "upstream_week"}
				ref.RetryAfter = int(until.Sub(now)/time.Second) + 1
				return ref, nil
			}
		}
	}
	caps, err := m.Family.FamilyLimits(ctx, r.uid)
	if err != nil {
		return nil, err
	}
	a, ok := caps[r.family]
	if !ok {
		return nil, nil
	}
	now := m.now()
	var fresh []string
	for _, w := range familylimits.Windows {
		c := a.Get(w)
		if c <= 0 {
			continue
		}
		fw := famWin{family: r.family, window: w, span: FamilySpan(w), cap: c, start: now}
		start, active, err := familyBlock(ctx, m.Ledger.DB, r.uid, r.family, w, now)
		if err != nil {
			return nil, err
		}
		if active {
			fw.start = start
			if fw.spent, err = m.Ledger.FamilySpent(ctx, r.uid, r.family, start); err != nil {
				return nil, err
			}
			if w == familylimits.D30 {
				if oldest, ok, err := m.Ledger.FamilyOldest(ctx, r.uid, r.family, start); err != nil {
					return nil, err
				} else if ok {
					fw.start = oldest
				}
			}
		} else {
			fresh = append(fresh, w)
		}
		r.famWindows = append(r.famWindows, fw)
	}
	m.mu.Lock()
	us := m.user(r.uid)
	r.famCommitted0 = us.famCommitted[r.family]
	others := m.runningFamilyLocked(r.uid, r.family, nil)
	m.mu.Unlock()
	for _, fw := range r.famWindows {
		if fw.spent+others+lower >= fw.cap {
			m.logf("metering: user %d over %s %s allowance (%s of %s)", r.uid, r.family, fw.window,
				FormatUSD(fw.spent+others, true), FormatUSD(fw.cap, false))
			if m.Mode == ModeEnforce {
				ref := &Refusal{Status: 429, Type: "usage_limit_reached", Message: FamilyMessage(r.family, fw.window, fw.resetIn(now)), Family: r.family, Window: fw.window}
				ref.RetryAfter = int(fw.resetIn(now)/time.Second) + 1
				return ref, nil
			}
		}
	}
	for _, w := range fresh {
		if err := startBlock(ctx, m.Ledger.DB, r.uid, r.family, w, now); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// observeFamily is the stream cut check of the run's family windows
// (caller holds m.mu).
func (m *Meter) observeFamilyLocked(r *Run) *Cut {
	if len(r.famWindows) == 0 {
		return nil
	}
	us := m.user(r.uid)
	total := us.famCommitted[r.family] - r.famCommitted0 + m.runningFamilyLocked(r.uid, r.family, nil)
	now := m.now()
	for _, fw := range r.famWindows {
		if fw.spent+total > fw.cap {
			r.cut = true
			m.logf("metering: user %d stream cut at %s %s allowance", r.uid, r.family, fw.window)
			return &Cut{Window: Window{Period: r.family + "-" + fw.window, Span: fw.span, Cap: fw.cap},
				Message: FamilyMessage(r.family, fw.window, fw.resetIn(now))}
		}
	}
	return nil
}

// pricesTable is the price table in force, re-reading PricesPath when the
// file changed (a bad file keeps the previous table).
func (m *Meter) pricesTable() *PriceTable {
	if m.PricesPath == "" {
		return m.Prices
	}
	m.pwatch.mu.Lock()
	defer m.pwatch.mu.Unlock()
	m.pwatch.path = m.PricesPath
	if ch, missing := m.pwatch.changed(m.now()); ch {
		switch {
		case missing:
			m.Prices = DefaultPrices()
		default:
			if t, err := LoadPrices(m.PricesPath); err != nil {
				m.logf("metering: price file %s invalid, previous prices kept: %v", m.PricesPath, err)
			} else {
				m.Prices = t
			}
		}
	}
	return m.Prices
}
