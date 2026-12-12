package gateway

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- Python csv

var errCSV = errors.New("csv")

// pyCSVLines splits like io.StringIO(text, newline=""): lines end after "\n",
// "\r\n" or a lone "\r", and keep their terminators.
func pyCSVLines(text string) []string {
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\n':
			out = append(out, text[start:i+1])
			start = i + 1
		case '\r':
			if i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			out = append(out, text[start:i+1])
			start = i + 1
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

// pyCSVRecords is csv.reader(io.StringIO(text, newline=""), strict=True) with
// the excel dialect: "," delimiter, '"' quote with doubling, no escape char.
func pyCSVRecords(text string) ([][]string, error) {
	const (
		startRecord = iota
		startField
		inField
		inQuoted
		quoteInQuoted
		eatCRNL
	)
	const fieldLimit = 131072
	var records [][]string
	var fields []string
	var field []rune
	state := startRecord
	save := func() { fields = append(fields, string(field)); field = field[:0] }
	add := func(r rune) error {
		if len(field) >= fieldLimit {
			return errCSV
		}
		field = append(field, r)
		return nil
	}
	const eol rune = -1
	for _, line := range pyCSVLines(text) {
		chars := append([]rune(line), eol)
		for _, c := range chars {
			switch state {
			case startRecord:
				if c == eol {
					break
				}
				if c == '\n' || c == '\r' {
					state = eatCRNL
					break
				}
				state = startField
				fallthrough
			case startField:
				switch {
				case c == '\n' || c == '\r' || c == eol:
					save()
					if c == eol {
						state = startRecord
					} else {
						state = eatCRNL
					}
				case c == '"':
					state = inQuoted
				case c == ',':
					save()
				default:
					if err := add(c); err != nil {
						return nil, err
					}
					state = inField
				}
			case inField:
				switch {
				case c == '\n' || c == '\r' || c == eol:
					save()
					if c == eol {
						state = startRecord
					} else {
						state = eatCRNL
					}
				case c == ',':
					save()
					state = startField
				default:
					if err := add(c); err != nil {
						return nil, err
					}
				}
			case inQuoted:
				switch {
				case c == eol:
				case c == '"':
					state = quoteInQuoted
				default:
					if err := add(c); err != nil {
						return nil, err
					}
				}
			case quoteInQuoted:
				switch {
				case c == '"':
					if err := add(c); err != nil {
						return nil, err
					}
					state = inQuoted
				case c == ',':
					save()
					state = startField
				case c == '\n' || c == '\r' || c == eol:
					save()
					if c == eol {
						state = startRecord
					} else {
						state = eatCRNL
					}
				default:
					return nil, errCSV // strict: ',' expected after '"'
				}
			case eatCRNL:
				switch {
				case c == '\n' || c == '\r':
				case c == eol:
					state = startRecord
				default:
					return nil, errCSV // new-line character seen in unquoted field
				}
			}
		}
		if state == startRecord {
			records = append(records, fields)
			fields = nil
		}
	}
	if len(field) != 0 || state == inQuoted {
		return nil, errCSV // strict: unexpected end of data
	}
	if len(fields) > 0 {
		// Python discards a partial record only when nothing is pending; a
		// pending saved field without EOL cannot occur (every line ends in EOL).
		records = append(records, fields)
	}
	return records, nil
}

// ---------------------------------------------------------------- usage CSV

var (
	csvRequired = []string{"time", "input_tokens", "output_tokens", "cache_write_tokens",
		"cache_read_tokens", "reasoning_tokens", "cost_usd", "duration_ms"}
	tokenColumns = []string{"input_tokens", "output_tokens", "cache_write_tokens", "cache_read_tokens"}
	reCSVTime    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:$|[T ])`)
	reDigits     = regexp.MustCompile(`^[0-9]+$`)
)

// CSVRow is one validated export row (header order; "time" stripped).
type CSVRow = Row

// CSVRows is gateway._csv_rows: the supported named-column export, validated
// before claiming usage. Extra native columns and reordered headers are
// compatible; the eight consumed columns must be present. A known header with
// no rows means no activity; anything else unproven is unavailable.
func CSVRows(text string) ([]CSVRow, error) {
	rows, ok := csvRows(text)
	if !ok {
		return nil, errUsage
	}
	return rows, nil
}

func csvRows(text string) ([]CSVRow, bool) {
	text = strings.TrimPrefix(text, "\ufeff")
	recs, err := pyCSVRecords(text)
	if err != nil {
		return nil, false
	}
	var header []string
	i := 0
	for ; i < len(recs); i++ {
		if len(recs[i]) > 0 {
			header = recs[i]
			i++
			break
		}
	}
	if header == nil {
		return nil, false
	}
	seen := map[string]bool{}
	for j, f := range header {
		f = PyStrip(f)
		header[j] = f
		if f == "" || seen[f] {
			return nil, false
		}
		seen[f] = true
	}
	for _, r := range csvRequired {
		if !seen[r] {
			return nil, false
		}
	}
	out := []CSVRow{}
	for ; i < len(recs); i++ {
		values := recs[i]
		if len(values) == 0 {
			continue
		}
		if len(values) != len(header) {
			return nil, false
		}
		row := zipRow(header, values)
		ts := PyStrip(get(row, "time"))
		if !reCSVTime.MatchString(ts) || !validISODate(ts[:10]) {
			return nil, false
		}
		row.set("time", ts)
		if _, ok := observedTokenCounts(row); !ok {
			return nil, false
		}
		for _, f := range []string{"reasoning_tokens", "duration_ms"} {
			v := PyStrip(get(row, f))
			if !reDigits.MatchString(v) {
				return nil, false
			}
			if _, err := strconv.ParseInt(v, 10, 64); err != nil {
				return nil, false // documented: Python ints are unbounded
			}
		}
		out = append(out, row)
	}
	return out, true
}

func validISODate(s string) bool {
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Year() >= 1
}

// observedTokenCounts: input/output exclude cache columns; reasoning is
// already included in output. This is observed work, not native budget
// deduction.
func observedTokenCounts(row Row) ([4]int64, bool) {
	var v [4]int64
	for i, k := range tokenColumns {
		s, ok := row.Get(k)
		if !ok {
			return v, false
		}
		s = PyStrip(s)
		if !reDigits.MatchString(s) {
			return v, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// ToFloat is gateway._to_float for a CSV string: a finite nonnegative estimated
// cost, or false when not actually known.
func ToFloat(s string) (float64, bool) {
	if PyStrip(s) == "" {
		return 0, false
	}
	f, ok := PyFloat(s)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
}

// UsageSummary holds observed normalized tokens and known estimated costs.
// Cost is a provider estimate only; never settled cash or profit.
type UsageSummary struct {
	Requests            int64
	Tokens              int64
	Cost                float64
	UnknownCostRequests int64
	Available           bool
}

func addCSVUsage(s *UsageSummary, row Row) bool {
	counts, ok := observedTokenCounts(row)
	if !ok {
		return false
	}
	s.Requests++
	s.Tokens += counts[0] + counts[1] + counts[2] + counts[3]
	cost, known := ToFloat(get(row, "cost_usd"))
	if !known {
		s.UnknownCostRequests++
		return true
	}
	s.Cost += cost
	return !math.IsInf(s.Cost, 0) && !math.IsNaN(s.Cost)
}

// UsageSummaryFor is gateway.usage_summary(period): period is today/1d, 7d
// or 30d. Malformed counters make the result unavailable.
func (c *Client) UsageSummaryFor(period string) (UsageSummary, error) {
	p := period
	if p == "1d" {
		p = "today"
	}
	if p != "today" && p != "7d" && p != "30d" {
		return UsageSummary{}, valErr("bad usage period " + pyRepr(period))
	}
	total := UsageSummary{Available: true}
	out, err := c.run("usage", "--csv", p)
	if err != nil {
		return UsageSummary{}, errUsage
	}
	rows, ok := csvRows(out)
	if !ok {
		return UsageSummary{}, errUsage
	}
	for _, r := range rows {
		if !addCSVUsage(&total, r) {
			return UsageSummary{}, errUsage
		}
	}
	return total, nil
}

// DailyRow is (date, requests, observed_tokens, known_estimated_cost).
type DailyRow struct {
	Date     string
	Requests int64
	Tokens   int64
	Cost     float64
}

// DailyUsage is usage_daily's rows plus local unknown-cost provenance.
type DailyUsage struct {
	Rows                []DailyRow
	UnknownCostByDay    map[string]int64
	UnknownCostRequests int64
}

// PyRound is Python round(x, n) for a float (correctly rounded, half-even on
// the exact binary value).
func PyRound(x float64, n int) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return x
	}
	f, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', n, 64), 64)
	return f
}

// UsageDaily is gateway.usage_daily(days): days is clamped to 1..31.
func (c *Client) UsageDaily(days int) (DailyUsage, error) {
	if days < 1 {
		days = 1
	}
	if days > 31 {
		days = 31
	}
	out, err := c.run("usage", "--csv", "--days", strconv.Itoa(days))
	if err != nil {
		return DailyUsage{}, errUsage
	}
	rows, ok := csvRows(out)
	if !ok {
		return DailyUsage{}, errUsage
	}
	byDay := map[string]*UsageSummary{}
	for _, r := range rows {
		day := string([]rune(get(r, "time"))[:10])
		d := byDay[day]
		if d == nil {
			d = &UsageSummary{Available: true}
			byDay[day] = d
		}
		if !addCSVUsage(d, r) {
			return DailyUsage{}, errUsage
		}
	}
	today := time.Now()
	if c.Today != nil {
		today = c.Today()
	}
	base := time.Date(today.Year(), today.Month(), today.Day(), 12, 0, 0, 0, time.UTC)
	res := DailyUsage{UnknownCostByDay: map[string]int64{}}
	for i := days - 1; i >= 0; i-- {
		ds := base.AddDate(0, 0, -i).Format("2006-01-02")
		d := byDay[ds]
		if d == nil {
			d = &UsageSummary{}
		}
		res.Rows = append(res.Rows, DailyRow{ds, d.Requests, d.Tokens, PyRound(d.Cost, 4)})
		res.UnknownCostByDay[ds] = d.UnknownCostRequests
		res.UnknownCostRequests += d.UnknownCostRequests
	}
	return res, nil
}

// LogRow is one normalized request log row (gateway._normalize_log_row).
// Consumers must honor CostKnown=false (CostUSD is then 0).
type LogRow struct {
	Time, KeyName, RequestedModel, ServedModel string
	InputTokens, OutputTokens                  int64
	CacheWriteTokens, CacheReadTokens          int64
	ReasoningTokens, TotalTokens               int64
	CostUSD                                    float64
	CostKnown                                  bool
	Status, ProviderAccount                    string
	DurationMS                                 int64
}

// RequestLogs is gateway.request_logs(days, account): complete per-request rows
// from the native CSV export. days falls back to 7 when not an int and is
// clamped to 1..90; a failed or incomplete export is a static GatewayError.
func (c *Client) RequestLogs(days *Amount, account string) ([]LogRow, error) {
	d, err := pyIntOf(days)
	if err != nil {
		d = 7
	}
	if d < 1 {
		d = 1
	}
	if d > 90 {
		d = 90
	}
	args := []string{"usage", "--csv", "--days", strconv.FormatInt(d, 10)}
	if account != "" {
		args = append(args, "--account", account)
	}
	out, err := c.run(args...)
	if err != nil {
		return nil, errUsage
	}
	rows, ok := csvRows(out)
	if !ok {
		return nil, errUsage
	}
	res := []LogRow{}
	for _, r := range rows {
		r := r
		row, err := NormalizeLogRecord(func(k string) any {
			if v, ok := r.Get(k); ok {
				return v
			}
			return nil
		})
		if err != nil {
			return nil, errUsage
		}
		res = append(res, row)
	}
	return res, nil
}

// NormalizeLogRecord is gateway._normalize_log_row over one record whose
// values are Python str/int/float/bool/None (string, int64, float64, bool, nil).
func NormalizeLogRecord(get func(string) any) (LogRow, error) {
	var counts [4]int64
	for i, k := range tokenColumns {
		switch v := get(k).(type) {
		case int64:
			if v < 0 {
				return LogRow{}, valErr("Observed token counters unavailable")
			}
			counts[i] = v
		case string:
			t := PyStrip(v)
			n, err := strconv.ParseInt(t, 10, 64)
			if !reDigits.MatchString(t) || err != nil {
				return LogRow{}, valErr("Observed token counters unavailable")
			}
			counts[i] = n
		default:
			return LogRow{}, valErr("Observed token counters unavailable")
		}
	}
	s := func(k string) string { v, _ := get(k).(string); return v }
	cost, known := toFloatAny(get("cost_usd"))
	return LogRow{
		Time:             PyStrip(s("time")),
		KeyName:          PyStrip(firstNonEmpty(s("caller_key_name"), s("agent"))),
		RequestedModel:   PyStrip(s("requested_model")),
		ServedModel:      PyStrip(firstNonEmpty(s("served_model"), s("model"))),
		InputTokens:      counts[0],
		OutputTokens:     counts[1],
		CacheWriteTokens: counts[2],
		CacheReadTokens:  counts[3],
		ReasoningTokens:  toIntAny(get("reasoning_tokens")),
		TotalTokens:      counts[0] + counts[1] + counts[2] + counts[3],
		CostUSD:          cost,
		CostKnown:        known,
		Status:           PyStrip(s("status")),
		ProviderAccount:  PyStrip(s("provider_account")),
		DurationMS:       toIntAny(get("duration_ms")),
	}, nil
}

func toFloatAny(v any) (float64, bool) {
	switch x := v.(type) {
	case string:
		return ToFloat(x)
	case int64:
		return float64(x), x >= 0
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
			return 0, false
		}
		return x, true
	}
	return 0, false // None, bool and other types are unknown
}

func toIntAny(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case int64:
		if x < 0 {
			return 0
		}
		return x
	case float64:
		return toInt(PyFloatRepr(x))
	case string:
		return toInt(x)
	}
	return 0
}

// toInt is gateway._to_int for already-validated digit strings.
func toInt(s string) int64 {
	d, ok := ParsePyDecimal(firstNonEmpty(s, "0"))
	if !ok || !d.IsFinite() || d.Negative() {
		return 0
	}
	if d.Exp < -400 || d.Adjusted() > 30 {
		return 0
	}
	if !d.Int().IsInt64() {
		return 0
	}
	return d.Int().Int64()
}

// KeyUsage is one key with its native windows and one deterministic summary
// window. The scalar fields describe ONE explicit measurement window; they are
// neither a request total nor lifetime usage across overlapping caps.
type KeyUsage struct {
	Name, ID, State  string
	TokensUsed       int64
	TokensCap        *int64
	CostUsed         float64
	CostCap          *float64
	Period           string
	PeriodCode       string
	Window           string
	Windows          []LimitUsage
	MeasurementState string // unavailable | unlimited | window
}

var reHD = regexp.MustCompile(`^([1-9][0-9]*)(h|d)$`)

type windowOrder struct {
	unknown bool
	seconds int64
	code    string
	period  string
	window  string
}

func orderOf(u LimitUsage) windowOrder {
	var secs int64
	known := true
	switch u.PeriodCode {
	case "day":
		secs = 86400
	case "week":
		secs = 604800
	default:
		if m := reHD.FindStringSubmatch(u.PeriodCode); m != nil {
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err == nil {
				mul := int64(86400)
				if m[2] == "h" {
					mul = 3600
				}
				secs = n * mul
			} else {
				known = false
			}
		} else {
			known = false
		}
	}
	return windowOrder{!known, secs, u.PeriodCode, u.Period, u.Window}
}

func (a windowOrder) less(b windowOrder) bool {
	if a.unknown != b.unknown {
		return !a.unknown
	}
	if a.seconds != b.seconds {
		return a.seconds < b.seconds
	}
	if a.code != b.code {
		return a.code < b.code
	}
	if a.period != b.period {
		return a.period < b.period
	}
	return a.window < b.window
}

// KeyUsageAll lists every key's independent native windows with one summary:
// the shortest recognized configured period, then a stable textual fallback.
// Used/cap and token/cost always come from the same window. Keys whose state
// cannot be verified keep zero scalars marked "unavailable".
func (c *Client) KeyUsageAll() ([]KeyUsage, error) {
	keys, err := c.listKeys()
	if err != nil {
		return nil, err
	}
	out := []KeyUsage{}
	for _, k := range keys {
		ku := KeyUsage{Name: k.Name, ID: k.ID, State: k.State, MeasurementState: "unavailable", Windows: []LimitUsage{}}
		c.measure(k, &ku)
		out = append(out, ku)
	}
	return out, nil
}

func (c *Client) measure(k KeyRow, ku *KeyUsage) {
	windows, err := c.usage(k.ID, true)
	if err != nil {
		return
	}
	if len(windows) == 0 {
		// A confirmed unlimited state requires the actual native response.
		diag, err := c.run("gateway-key", "limit", k.ID, "list")
		if err != nil || PyStrip(diag) != k.Name+": no limit" {
			return
		}
		ku.MeasurementState = "unlimited"
		return
	}
	seen := map[string]bool{}
	for _, w := range windows {
		if w.Window == "" || w.TokensUsed < 0 || w.TokensCap != nil && *w.TokensCap <= 0 ||
			math.IsNaN(w.CostUsed) || math.IsInf(w.CostUsed, 0) || w.CostUsed < 0 ||
			w.CostCap != nil && (math.IsNaN(*w.CostCap) || math.IsInf(*w.CostCap, 0) || *w.CostCap <= 0) {
			return
		}
		id := firstNonEmpty(w.PeriodCode, w.Period, w.Window)
		if seen[id] {
			return
		}
		seen[id] = true
	}
	sel := windows[0]
	for _, w := range windows[1:] {
		if orderOf(w).less(orderOf(sel)) {
			sel = w
		}
	}
	ku.TokensUsed, ku.TokensCap = sel.TokensUsed, sel.TokensCap
	ku.CostUsed, ku.CostCap = PyRound(sel.CostUsed, 4), sel.CostCap
	ku.Period, ku.PeriodCode, ku.Window = sel.Period, sel.PeriodCode, sel.Window
	ku.Windows = append([]LimitUsage(nil), windows...)
	ku.MeasurementState = "window"
}
