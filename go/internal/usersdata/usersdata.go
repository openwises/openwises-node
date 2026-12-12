// Package usersdata is the Go port of the limit/plan data side of
// platform/app/users.py: limit-value parsing (_num), effective limits, plan
// models, and the managed quota writers set_user_limits, edit_user,
// change_plan, apply_plan, save_plan and delete_plan.
//
// Quota-safety pins (identical to Python):
//   - every value is validated before any write: NaN/Inf, negative, sub-cent,
//     non-integral tokens and out-of-range values are rejected with zero
//     native (CLI) calls and no DB change;
//   - native limit/model changes run while the SQL write lock (BEGIN
//     IMMEDIATE) is held; a native failure rolls the DB back and restores the
//     previous native policy under the same lock; a failed restoration
//     suspends the user (reason quota_sync_failed) instead of leaving a key on
//     an unverified policy;
//   - a lost or failed commit is resolved from durable audit proof under a
//     fresh lock and never overwrites a newer committed policy;
//   - error messages never echo native/CLI context.
//
// Page rendering, invitations, activation, provisioning and IDE hooks stay in
// the instanceweb/ops slices; they call this package through Store.
package usersdata

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/gateway"
)

// UserError is Python's UserError: a Chinese template plus parameters. Error()
// is the formatted Chinese text (str(e)); translation layers use Template and
// Params.
type UserError struct {
	Template string
	Params   map[string]any
}

func (e *UserError) Error() string {
	msg := e.Template
	for k, v := range e.Params {
		msg = strings.ReplaceAll(msg, "{"+k+"}", fmt.Sprint(v))
	}
	return msg
}

func userErr(t string, kv ...any) *UserError {
	e := &UserError{Template: t, Params: map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.Params[kv[i].(string)] = kv[i+1]
	}
	return e
}

// IsUserError reports whether err is a UserError.
func IsUserError(err error) bool {
	var u *UserError
	return errors.As(err, &u)
}

// Messages shared with the translation catalog.
const (
	MsgUserMissing     = "用户不存在"
	MsgLimitsFailed    = "额度保存失败，原设置已保留。"
	MsgEditFailed      = "保存失败，用户资料未更改；网关原设置已恢复。"
	MsgPaused          = "网关同步及恢复未完成，账号已暂停；请检查额度后恢复。"
	MsgUnconfirmed     = "网关结果未能确认，请核对当前配置后重试。"
	MsgNotFinite       = "数字必须为有限的非负数"
	MsgBadInteger      = "数量必须为有效整数"
	MsgBadNumber       = "数字格式不对：{v}"
	MsgCostRange       = "费用上限超出有效范围"
	MsgCostCents       = "费用上限必须以0.01美元为单位"
	MsgPlanMissing     = "套餐不存在"
	MsgBadEmail        = "邮箱格式不正确"
	MsgBadGroup        = "模型分组无效"
	MsgPlanNameEmpty   = "套餐名称不能为空"
	MsgPlanDays        = "时长（天）必须大于 0"
	MsgPlanDuplicate   = "已经有同名套餐"
	MsgPlanInUse       = "还有 {n} 个用户在用这个套餐，先给他们换套餐"
	MsgPlanHasPayments = "此套餐已关联支付报价或订单，请下架报价并保留套餐记录。"
)

// TrackOnlyTokens: a plan with no monthly cap still gets one this large, so
// its usage is counted.
const TrackOnlyTokens int64 = 1_000_000_000_000_000

// LimitFields are the per-window cap columns shared by users and plans.
var LimitFields = []string{"win5h_tokens", "win5h_cost", "day_tokens", "day_cost",
	"week_tokens", "week_cost", "month_tokens", "month_cost"}

// Kind selects _num's int or float parsing.
type Kind int

const (
	KindInt Kind = iota
	KindFloat
)

const (
	decEmax  = 999999
	decEtiny = -999999 - 100 + 1 // Emin - prec + 1 under prec=100
)

// pyStr is str(v) for the values forms and SQLite rows carry.
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		return gateway.PyFloatRepr(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	case []byte:
		return fmt.Sprintf("b%q", x)
	}
	return fmt.Sprint(v)
}

// Num is users._num: nil for an empty or zero value, int64 (KindInt, with
// K/M/B suffixes) or float64 (KindFloat, whole cents), else a UserError.
// Arithmetic follows Decimal under a 100-digit context (Emax 999999).
func Num(v any, kind Kind) (any, error) {
	value := ""
	if v != nil {
		value = gateway.PyStrip(pyStr(v))
	}
	value = strings.ReplaceAll(value, ",", "")
	if value == "" {
		return nil, nil
	}
	rs := []rune(value)
	if len(rs) > 80 {
		return nil, userErr(MsgBadInteger)
	}
	mult := int64(1)
	if kind == KindInt {
		switch rs[len(rs)-1] {
		case 'k', 'K':
			mult = 1_000
		case 'm', 'M':
			mult = 1_000_000
		case 'b', 'B':
			mult = 1_000_000_000
		}
		if mult != 1 {
			value = string(rs[:len(rs)-1])
		}
	}
	d, ok := gateway.ParsePyDecimal(value)
	if !ok || d.Special == 's' {
		return nil, userErr(MsgBadNumber, "v", value)
	}
	if !d.IsFinite() || d.Negative() {
		return nil, userErr(MsgNotFinite)
	}
	if d.Coef.Sign() != 0 {
		d.Coef = new(big.Int).Mul(d.Coef, big.NewInt(mult))
		if d.Adjusted() > decEmax {
			return nil, userErr(MsgBadNumber, "v", value) // Overflow is trapped
		}
		if d.Exp < decEtiny && roundsToZero(d) {
			return nil, nil // subnormal underflow to zero (not trapped)
		}
	}
	if d.IsZero() {
		return nil, nil
	}
	if kind == KindInt {
		if !d.IsIntegral() || d.GreaterThan(gateway.MaxInt64Rat()) {
			return nil, userErr(MsgBadInteger)
		}
		return d.Int().Int64(), nil
	}
	if d.GreaterThan(gateway.MaxCentsRat()) {
		return nil, userErr(MsgCostRange)
	}
	if d.LessThan(gateway.OneCentRat()) || !d.IsWholeCents() {
		return nil, userErr(MsgCostCents)
	}
	return d.Float(), nil
}

// roundsToZero: rounding coef*10^exp half-even to exponent Etiny yields 0.
func roundsToZero(d gateway.PyDecimal) bool {
	shift := int64(decEtiny) - d.Exp
	digits := int64(len(d.Coef.String()))
	if shift > digits {
		return true
	}
	if shift < digits {
		return false
	}
	half := new(big.Int).Mul(big.NewInt(5), new(big.Int).Exp(big.NewInt(10), big.NewInt(shift-1), nil))
	return d.Coef.Cmp(half) <= 0 // < 0.5 rounds down; exactly 0.5 rounds to even 0
}

// Row is one SQLite row as Python sqlite3.Row/dict values: int64, float64,
// string, []byte or nil.
type Row map[string]any

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != ""
	case []byte:
		return len(x) != 0
	case bool:
		return x
	}
	return true
}

func amount(v any) *gateway.Amount {
	switch x := v.(type) {
	case nil:
		return nil
	case int64:
		return gateway.Int(x)
	case float64:
		return gateway.Float(x)
	case bool:
		if x {
			return gateway.Int(1)
		}
		return gateway.Int(0)
	}
	return gateway.Str(pyStr(v))
}

func limitsFrom(d func(string) any) []gateway.Limit {
	var out []gateway.Limit
	for _, w := range []struct{ period, prefix string }{{"5h", "win5h"}, {"day", "day"}, {"week", "week"}} {
		t, c := d(w.prefix+"_tokens"), d(w.prefix+"_cost")
		if truthy(t) || truthy(c) {
			out = append(out, gateway.Limit{Period: w.period, Tokens: amount(t), Cost: amount(c)})
		}
	}
	t, c := d("month_tokens"), d("month_cost")
	if truthy(t) || truthy(c) {
		out = append(out, gateway.Limit{Period: "month", Tokens: amount(t), Cost: amount(c)})
	} else {
		out = append(out, gateway.Limit{Period: "month", Tokens: gateway.Int(TrackOnlyTokens)})
	}
	return out
}

// PlanLimits is users.plan_limits.
func PlanLimits(plan Row) []gateway.Limit { return limitsFrom(func(k string) any { return plan[k] }) }

// EffectiveLimits: a nonempty per-user override wins over the plan field.
func EffectiveLimits(user, plan Row) []gateway.Limit {
	return limitsFrom(func(k string) any {
		if uv := user[k]; truthy(uv) {
			return uv
		}
		if plan == nil {
			return nil
		}
		return plan[k]
	})
}

// PlanModels is users.plan_models: the plan's space-separated patterns.
func PlanModels(plan Row) []string {
	if plan == nil || !truthy(plan["models"]) {
		return []string{}
	}
	return gateway.PySplit(pyStr(plan["models"]))
}

// Gateway is the native policy writer (implemented by *gateway.Client).
type Gateway interface {
	SetLimits(keyID string, limits []gateway.Limit) error
	SetModels(keyID string, patterns []string) error
}

// Store runs the managed writers against the instance platform DB.
type Store struct {
	DB      *sql.DB
	Gateway Gateway
	// Now is db.now_ts (seconds); Token is secrets.token_hex(16).
	Now   func() int64
	Token func() string
	// Session runs body on one fresh connection like Python's db(): commit on
	// success, rollback on error. Nil uses DefaultSession; tests wrap it to
	// inject lost or failed commits.
	Session func(ctx context.Context, body func(*Conn) error) error
}

func (s *Store) now() int64 {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().Unix()
}

func (s *Store) token() string {
	if s.Token != nil {
		return s.Token()
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Store) session(ctx context.Context, body func(*Conn) error) error {
	if s.Session != nil {
		return s.Session(ctx, body)
	}
	return s.DefaultSession(ctx, body)
}

// Conn is one connection with Python sqlite3 legacy transaction semantics:
// DML implicitly opens a deferred transaction, and the session commits
// whatever transaction is open when the body returns.
type Conn struct {
	c    *sql.Conn
	ctx  context.Context
	inTx bool
}

// Raw exposes the underlying connection (tests and callers sharing the lock).
func (c *Conn) Raw() *sql.Conn { return c.c }

func isDML(q string) bool {
	w := strings.ToUpper(strings.Fields(strings.TrimSpace(q) + " x")[0])
	return w == "INSERT" || w == "UPDATE" || w == "DELETE" || w == "REPLACE"
}

// Exec runs one statement.
func (c *Conn) Exec(q string, args ...any) (sql.Result, error) {
	up := strings.ToUpper(strings.TrimSpace(q))
	if isDML(q) && !c.inTx {
		if _, err := c.c.ExecContext(c.ctx, "BEGIN"); err != nil {
			return nil, err
		}
		c.inTx = true
	}
	r, err := c.c.ExecContext(c.ctx, q, args...)
	if err != nil {
		return r, err
	}
	switch {
	case strings.HasPrefix(up, "BEGIN"):
		c.inTx = true
	case up == "COMMIT" || up == "ROLLBACK" || strings.HasPrefix(up, "END"):
		c.inTx = false
	}
	return r, nil
}

// Commit commits an open transaction (sqlite3 Connection.commit()).
func (c *Conn) Commit() error {
	if !c.inTx {
		return nil
	}
	_, err := c.c.ExecContext(c.ctx, "COMMIT")
	if err == nil {
		c.inTx = false
	}
	return err
}

// Rollback rolls back an open transaction (sqlite3 Connection.rollback()).
func (c *Conn) Rollback() error {
	if !c.inTx {
		return nil
	}
	c.inTx = false
	_, err := c.c.ExecContext(c.ctx, "ROLLBACK")
	return err
}

// QueryRow returns the first row of q as a Row, or nil.
func (c *Conn) QueryRow(q string, args ...any) (Row, error) {
	rows, err := c.Query(q, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// Query returns all rows of q.
func (c *Conn) Query(q string, args ...any) ([]Row, error) {
	rs, err := c.c.QueryContext(c.ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	cols, err := rs.Columns()
	if err != nil {
		return nil, err
	}
	var out []Row
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := Row{}
		for i, col := range cols {
			r[col] = vals[i]
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

// DefaultSession opens a connection (foreign keys on, 30 s busy timeout, WAL),
// runs body, commits on success and rolls back on error.
func (s *Store) DefaultSession(ctx context.Context, body func(*Conn) error) error {
	raw, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer raw.Close()
	c := &Conn{c: raw, ctx: ctx}
	for _, p := range []string{"PRAGMA busy_timeout = 30000", "PRAGMA foreign_keys = ON", "PRAGMA journal_mode = WAL"} {
		if _, err := raw.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	if err := body(c); err != nil {
		_ = c.Rollback()
		return err
	}
	if err := c.Commit(); err != nil {
		_ = c.Rollback()
		return err
	}
	return nil
}

func (s *Store) audit(c *Conn, actor, action, target, detail string) error {
	_, err := c.Exec("INSERT INTO audit_log (actor, action, target, detail, created_at) VALUES (?,?,?,?,?)",
		actor, action, target, detail, s.now())
	return err
}

// GetUser is users.get_user.
func GetUser(c *Conn, userID int64) (Row, error) {
	u, err := c.QueryRow("SELECT * FROM users WHERE id=?", userID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, userErr(MsgUserMissing)
	}
	return u, nil
}

// GetPlan is users.get_plan: nil for a falsy id or a missing plan.
func GetPlan(c *Conn, planID any) (Row, error) {
	if !truthy(planID) {
		return nil, nil
	}
	return c.QueryRow("SELECT * FROM plans WHERE id=?", planID)
}

func (s *Store) pauseUncertain(c *Conn, userID int64, actor string) (bool, error) {
	r, err := c.Exec("UPDATE users SET status='suspended',reason='quota_sync_failed' WHERE id=? AND status='active'", userID)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	if err := s.audit(c, actor, "user.limits.uncertain", strconv.FormatInt(userID, 10), "quota sync requires review"); err != nil {
		return false, err
	}
	return n > 0, nil
}

const proofColumns = "id,actor,action,target,detail,created_at"

func writerProof(c *Conn, operation string) (Row, error) {
	r, err := c.QueryRow("SELECT " + proofColumns + " FROM audit_log WHERE id=last_insert_rowid()")
	if err != nil {
		return nil, err
	}
	if r == nil || !strings.Contains(pyStr(r["detail"]), operation) {
		return nil, userErr(MsgUnconfirmed)
	}
	return r, nil
}

// pyEq is Python == for SQLite values (1 == 1.0, bytes != str).
func pyEq(a, b any) bool {
	switch x := a.(type) {
	case int64:
		switch y := b.(type) {
		case int64:
			return x == y
		case float64:
			return float64(x) == y
		}
		return false
	case float64:
		switch y := b.(type) {
		case int64:
			return x == float64(y)
		case float64:
			return x == y
		}
		return false
	case []byte:
		y, ok := b.([]byte)
		return ok && string(x) == string(y)
	}
	return a == b
}

func rowsEqual(a, b Row) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !pyEq(v, w) {
			return false
		}
	}
	return true
}

func identityEqual(a, b Row) bool {
	for _, k := range []string{"id", "username", "created_at"} {
		if !pyEq(a[k], b[k]) {
			return false
		}
	}
	return true
}

// nativeTarget compares the validated command policy, not all DB columns.
func nativeTarget(user, plan Row) (string, error) {
	if plan == nil {
		return "", &gateway.ValueError{Msg: "native plan unavailable"}
	}
	var parts []string
	for _, l := range EffectiveLimits(user, plan) {
		a, err := l.Args()
		if err != nil {
			return "", err
		}
		parts = append(parts, strings.Join(a, "\x00"))
	}
	ms := map[string]bool{}
	for _, m := range PlanModels(plan) {
		ms[m] = true
	}
	models := make([]string, 0, len(ms))
	for m := range ms {
		models = append(models, m)
	}
	sort.Strings(models)
	return strings.Join(parts, "\x01") + "\x02" + strings.Join(models, "\x00"), nil
}

type writerState struct {
	userID     int64
	actor      string
	operation  string
	proof      Row
	beforeUser Row
	beforePlan Row
	beforeKey  Row
	attempted  bool
	restore    func() error
}

// recover observes a commit or conditionally restores under a fresh write
// lock, never overwriting a later native policy or DB metadata.
func (s *Store) recover(ctx context.Context, w *writerState) (string, error) {
	var outcome string
	err := s.session(ctx, func(c *Conn) error {
		if _, err := c.Exec("BEGIN IMMEDIATE"); err != nil {
			return err
		}
		proofs, err := c.Query("SELECT "+proofColumns+" FROM audit_log WHERE instr(detail,?)>0", w.operation)
		if err != nil {
			return err
		}
		if len(proofs) > 0 {
			if len(proofs) == 1 && w.proof != nil && rowsEqual(proofs[0], w.proof) {
				outcome = "committed"
			} else {
				outcome = "ambiguous"
			}
			return nil
		}
		current, err := c.QueryRow("SELECT * FROM users WHERE id=?", w.userID)
		if err != nil {
			return err
		}
		var plan Row
		if current != nil {
			if plan, err = GetPlan(c, current["plan_id"]); err != nil {
				return err
			}
		}
		key, err := c.QueryRow("SELECT user_id,key_name,key_id,updated_at FROM gateway_keys WHERE user_id=?", w.userID)
		if err != nil {
			return err
		}
		changed := current == nil || !identityEqual(current, w.beforeUser) || !rowsEqual(key, w.beforeKey)
		if !changed {
			now, err := nativeTarget(current, plan)
			if err != nil {
				return err
			}
			before, err := nativeTarget(w.beforeUser, w.beforePlan)
			if err != nil {
				return err
			}
			changed = now != before
		}
		if changed {
			outcome = "changed"
			return s.audit(c, w.actor, "user.gateway.uncertain", strconv.FormatInt(w.userID, 10),
				"newer state retained; native outcome requires review")
		}
		outcome = "restored"
		if w.attempted {
			if w.restore() != nil {
				paused, err := s.pauseUncertain(c, w.userID, w.actor)
				if err != nil {
					return err
				}
				outcome = "ambiguous"
				if paused {
					outcome = "paused"
				}
			}
		}
		return nil
	})
	return outcome, err
}

func writerError(outcome, fallback string) error {
	switch outcome {
	case "paused":
		return userErr(MsgPaused)
	case "changed", "ambiguous":
		return userErr(MsgUnconfirmed)
	}
	return userErr(fallback)
}

// managed runs one managed write. stage performs the native effects and DB
// writes inside a savepoint while BEGIN IMMEDIATE is held; it returns the
// operation proof. The same compensation and recovery rules apply to every
// managed writer.
func (s *Store) managed(ctx context.Context, w *writerState, fallback string,
	prepare func(c *Conn) error, stage func(c *Conn) error) error {
	var failure error
	outcome := "restored"
	err := s.session(ctx, func(c *Conn) error {
		if _, err := c.Exec("BEGIN IMMEDIATE"); err != nil {
			return err
		}
		if err := prepare(c); err != nil {
			return err
		}
		if _, err := c.Exec("SAVEPOINT managed_gateway_write"); err != nil {
			return err
		}
		if err := stage(c); err != nil {
			if _, e := c.Exec("ROLLBACK TO managed_gateway_write"); e != nil {
				return e
			}
			w.proof = nil
			if w.attempted && w.restore() != nil {
				paused, e := s.pauseUncertain(c, w.userID, w.actor)
				if e != nil {
					return e
				}
				outcome = "ambiguous"
				if paused {
					outcome = "paused"
				}
			}
			failure = err
		}
		_, err := c.Exec("RELEASE managed_gateway_write")
		return err
	})
	if err != nil {
		if w.beforeUser != nil && (w.attempted || w.proof != nil) {
			out, rerr := s.recover(ctx, w)
			if rerr != nil {
				out = "ambiguous"
			}
			if out == "committed" {
				return nil
			}
			return writerError(out, fallback)
		}
		if IsUserError(err) {
			return err
		}
		return userErr(fallback)
	}
	if failure != nil {
		if IsUserError(failure) && outcome == "restored" {
			return failure
		}
		return writerError(outcome, fallback)
	}
	return nil
}

func copyRow(r Row) Row {
	out := Row{}
	for k, v := range r {
		out[k] = v
	}
	return out
}

// SetUserLimits commits per-user overrides after native acceptance and
// restores under the same DB lock. limits holds form values (strings or
// numbers) for LimitFields and "concurrency".
func (s *Store) SetUserLimits(ctx context.Context, userID int64, limits map[string]any, actor string) error {
	clean := map[string]any{}
	for _, f := range LimitFields {
		kind := KindInt
		if strings.HasSuffix(f, "_cost") {
			kind = KindFloat
		}
		v, err := Num(limits[f], kind)
		if err != nil {
			return err
		}
		clean[f] = v
	}
	conc, err := Num(limits["concurrency"], KindInt)
	if err != nil {
		return err
	}
	clean["concurrency"] = conc
	w := &writerState{userID: userID, actor: actor, operation: "lgw_" + s.token()}
	var newLimits []gateway.Limit
	w.restore = func() error {
		return s.Gateway.SetLimits(pyStr(w.beforeKey["key_id"]), EffectiveLimits(w.beforeUser, w.beforePlan))
	}
	return s.managed(ctx, w, MsgLimitsFailed, func(c *Conn) error {
		u, err := GetUser(c, userID)
		if err != nil {
			return err
		}
		w.beforeUser = u
		if w.beforePlan, err = GetPlan(c, u["plan_id"]); err != nil {
			return err
		}
		cand := copyRow(u)
		for k, v := range clean {
			cand[k] = v
		}
		newLimits = EffectiveLimits(cand, w.beforePlan)
		for _, l := range newLimits {
			if _, err := l.Args(); err != nil {
				return err
			}
		}
		w.beforeKey, err = c.QueryRow("SELECT user_id,key_name,key_id,updated_at FROM gateway_keys WHERE user_id=?", userID)
		return err
	}, func(c *Conn) error {
		if w.beforeKey != nil && truthy(w.beforeKey["key_id"]) && w.beforePlan != nil {
			w.attempted = true
			if err := s.Gateway.SetLimits(pyStr(w.beforeKey["key_id"]), newLimits); err != nil {
				return err
			}
		}
		args := []any{}
		for _, f := range LimitFields {
			args = append(args, clean[f])
		}
		args = append(args, clean["concurrency"], userID)
		if _, err := c.Exec("UPDATE users SET win5h_tokens=?,win5h_cost=?,day_tokens=?,day_cost=?,"+
			"week_tokens=?,week_cost=?,month_tokens=?,month_cost=?,concurrency=? WHERE id=?", args...); err != nil {
			return err
		}
		var parts []string
		for _, f := range append(append([]string(nil), LimitFields...), "concurrency") {
			if truthy(clean[f]) {
				parts = append(parts, f+"="+pyStr(clean[f]))
			} else {
				parts = append(parts, f+"=套餐")
			}
		}
		if err := s.audit(c, actor, "user.limits.set", pyStr(w.beforeUser["username"]),
			strings.Join(parts, ",")+"; operation="+w.operation); err != nil {
			return err
		}
		p, err := writerProof(c, w.operation)
		w.proof = p
		return err
	})
}

// EditResult is edit_user's {"gateway_synced": ...}.
type EditResult struct{ GatewaySynced bool }

func isEmailChar(r rune) bool { return gateway.IsPySpace(r) || r < 32 || r == '<' || r == '>' }

// formStr is str(form.get(k) or "").
func formStr(form map[string]any, k string) string {
	v := form[k]
	if !truthy(v) {
		return ""
	}
	return pyStr(v)
}

// parsePlanID is int(form.get("plan_id") or 0). overflow marks a Python int
// beyond SQLite's INTEGER range (the DB lookup then fails like Python's
// OverflowError).
func parsePlanID(v any) (id int64, overflow bool, ok bool) {
	if !truthy(v) {
		return 0, false, true
	}
	switch x := v.(type) {
	case int64:
		return x, false, true
	case float64:
		return int64(x), false, true
	case bool:
		return 1, false, true
	case string:
		if n, good := gateway.PyInt(x); good {
			return n, false, true
		}
		t := strings.TrimLeft(strings.ReplaceAll(gateway.PyStrip(x), "_", ""), "+-")
		if t != "" && strings.Trim(t, "0123456789") == "" {
			return 0, true, true
		}
	}
	return 0, false, false
}

// EditUser edits email/group/plan with same-lock native compensation; it
// never renews keys or changes status/expiry.
func (s *Store) EditUser(ctx context.Context, userID int64, form map[string]any, actor string) (EditResult, error) {
	email := gateway.PyStrip(formStr(form, "email"))
	group := formStr(form, "ugroup")
	if len([]rune(email)) > 254 || email != "" && (strings.Count(email, "@") != 1 || !allNonEmpty(strings.Split(email, "@")) ||
		strings.IndexFunc(email, isEmailChar) >= 0) {
		return EditResult{}, userErr(MsgBadEmail)
	}
	if group != "all" && group != "claude" && group != "openai" && group != "gemini" {
		return EditResult{}, userErr(MsgBadGroup)
	}
	planID, overflow, ok := parsePlanID(form["plan_id"])
	if !ok {
		return EditResult{}, userErr(MsgPlanMissing)
	}
	synced := false
	var plan Row
	w := &writerState{userID: userID, actor: actor, operation: "lgw_" + s.token()}
	w.restore = func() error {
		key := pyStr(w.beforeKey["key_id"])
		if err := s.Gateway.SetModels(key, PlanModels(w.beforePlan)); err != nil {
			return err
		}
		return s.Gateway.SetLimits(key, EffectiveLimits(w.beforeUser, w.beforePlan))
	}
	err := s.managed(ctx, w, MsgEditFailed, func(c *Conn) error {
		u, err := GetUser(c, userID)
		if err != nil {
			return err
		}
		w.beforeUser = u
		if w.beforePlan, err = GetPlan(c, u["plan_id"]); err != nil {
			return err
		}
		if overflow {
			return errors.New("Python int too large to convert to SQLite INTEGER")
		}
		if plan, err = GetPlan(c, planID); err != nil {
			return err
		}
		if plan == nil {
			return userErr(MsgPlanMissing)
		}
		w.beforeKey, err = c.QueryRow("SELECT user_id,key_name,key_id,updated_at FROM gateway_keys WHERE user_id=?", userID)
		return err
	}, func(c *Conn) error {
		u := w.beforeUser
		exp := u["expires_at"]
		live := exp == nil || pyGreater(exp, s.now())
		if !pyEq(int64(planID), u["plan_id"]) && pyStr(u["status"]) == "active" && live &&
			w.beforeKey != nil && truthy(w.beforeKey["key_id"]) {
			cand := copyRow(u)
			cand["plan_id"], cand["email"], cand["ugroup"] = planID, email, group
			w.attempted = true
			key := pyStr(w.beforeKey["key_id"])
			if err := s.Gateway.SetModels(key, PlanModels(plan)); err != nil {
				return err
			}
			if err := s.Gateway.SetLimits(key, EffectiveLimits(cand, plan)); err != nil {
				return err
			}
			synced = true
		}
		if _, err := c.Exec("UPDATE users SET email=?,ugroup=?,plan_id=? WHERE id=?", email, group, planID, userID); err != nil {
			return err
		}
		if err := s.audit(c, actor, "user.edit", pyStr(u["username"]),
			"email/group/plan; status/expiry/key preserved; operation="+w.operation); err != nil {
			return err
		}
		p, err := writerProof(c, w.operation)
		w.proof = p
		return err
	})
	if err != nil {
		return EditResult{}, err
	}
	return EditResult{GatewaySynced: synced}, nil
}

func pyGreater(a any, b int64) bool {
	switch x := a.(type) {
	case int64:
		return x > b
	case float64:
		return x > float64(b)
	}
	return false
}

func allNonEmpty(xs []string) bool {
	for _, x := range xs {
		if x == "" {
			return false
		}
	}
	return true
}

// ChangePlan is users.change_plan: edit_user keeping email and group.
func (s *Store) ChangePlan(ctx context.Context, userID, planID int64, actor string) (EditResult, error) {
	var u Row
	if err := s.session(ctx, func(c *Conn) error {
		var err error
		u, err = GetUser(c, userID)
		return err
	}); err != nil {
		return EditResult{}, err
	}
	return s.EditUser(ctx, userID, map[string]any{"email": u["email"], "ugroup": u["ugroup"], "plan_id": planID}, actor)
}

// ApplyPlan reads a fresh plan/key and keeps the managed DB lock through the
// native writes.
func (s *Store) ApplyPlan(ctx context.Context, userID int64) error {
	return s.session(ctx, func(c *Conn) error {
		if _, err := c.Exec("BEGIN IMMEDIATE"); err != nil {
			return err
		}
		u, err := GetUser(c, userID)
		if err != nil {
			return err
		}
		k, err := c.QueryRow("SELECT key_id FROM gateway_keys WHERE user_id=?", userID)
		if err != nil {
			return err
		}
		plan, err := GetPlan(c, u["plan_id"])
		if err != nil {
			return err
		}
		if k == nil || !truthy(k["key_id"]) || plan == nil {
			return nil
		}
		key := pyStr(k["key_id"])
		if err := s.Gateway.SetLimits(key, EffectiveLimits(u, plan)); err != nil {
			return err
		}
		return s.Gateway.SetModels(key, PlanModels(plan))
	})
}

// SavePlan creates or updates a plan and re-applies it to its active users;
// gateway errors per user are collected (other errors propagate).
func (s *Store) SavePlan(ctx context.Context, form map[string]any, actor string, planID int64) (int64, []string, error) {
	name := gateway.PyStrip(formStr(form, "name"))
	if name == "" {
		return 0, nil, userErr(MsgPlanNameEmpty)
	}
	text := map[string]string{}
	for _, k := range []string{"name_en", "name_zh", "ai_category_en", "ai_category_zh", "desc_en", "desc_zh"} {
		text[k] = gateway.PyStrip(formStr(form, k))
	}
	days, err := Num(form["duration_days"], KindInt)
	if err != nil {
		return 0, nil, err
	}
	if !truthy(days) {
		return 0, nil, userErr(MsgPlanDays)
	}
	models := strings.Join(gateway.PySplit(strings.ReplaceAll(formStr(form, "models"), ",", " ")), " ")
	vals := []any{name, text["name_en"], text["name_zh"], text["ai_category_en"], text["ai_category_zh"], text["desc_en"], text["desc_zh"], days}
	for _, f := range LimitFields {
		kind := KindInt
		if strings.HasSuffix(f, "_cost") {
			kind = KindFloat
		}
		v, err := Num(form[f], kind)
		if err != nil {
			return 0, nil, err
		}
		vals = append(vals, v)
	}
	ssh := int64(0)
	if truthy(form["ssh_access"]) {
		ssh = 1
	}
	conc, err := Num(form["concurrency"], KindInt)
	if err != nil {
		return 0, nil, err
	}
	vals = append(vals, models, ssh, conc)
	var active []int64
	err = s.session(ctx, func(c *Conn) error {
		var err error
		if planID != 0 {
			_, err = c.Exec("UPDATE plans SET name=?, name_en=?, name_zh=?, ai_category_en=?, ai_category_zh=?, desc_en=?, desc_zh=?, duration_days=?, win5h_tokens=?, win5h_cost=?, day_tokens=?, day_cost=?, week_tokens=?, week_cost=?, "+
				"month_tokens=?, month_cost=?, models=?, ssh_access=?, concurrency=? WHERE id=?", append(vals, planID)...)
			if err == nil {
				err = s.audit(c, actor, "plan.update", name, "")
			}
		} else {
			var r sql.Result
			r, err = c.Exec("INSERT INTO plans (name, name_en, name_zh, ai_category_en, ai_category_zh, desc_en, desc_zh, duration_days, win5h_tokens, win5h_cost, day_tokens, day_cost, week_tokens, week_cost, "+
				"month_tokens, month_cost, models, ssh_access, concurrency, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", append(vals, s.now())...)
			if err == nil {
				planID, _ = r.LastInsertId()
				err = s.audit(c, actor, "plan.create", name, "")
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return userErr(MsgPlanDuplicate)
			}
			return err
		}
		rows, err := c.Query("SELECT id FROM users WHERE plan_id=? AND status='active'", planID)
		for _, r := range rows {
			active = append(active, r["id"].(int64))
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	errs := []string{}
	for _, uid := range active {
		if err := s.ApplyPlan(ctx, uid); err != nil {
			if !gateway.IsGatewayError(err) {
				return 0, nil, err
			}
			errs = append(errs, err.Error())
		}
	}
	return planID, errs, nil
}

// DeletePlan deletes an unused plan with no payment offers or orders.
func (s *Store) DeletePlan(ctx context.Context, planID int64, actor string) error {
	return s.session(ctx, func(c *Conn) error {
		r, err := c.QueryRow("SELECT COUNT(*) AS n FROM users WHERE plan_id=?", planID)
		if err != nil {
			return err
		}
		if n := r["n"].(int64); n != 0 {
			return userErr(MsgPlanInUse, "n", n)
		}
		for _, table := range []string{"payment_offers", "payment_orders"} {
			exists, err := c.QueryRow("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", table)
			if err != nil {
				return err
			}
			if exists != nil {
				hit, err := c.QueryRow("SELECT 1 FROM "+table+" WHERE plan_id=? LIMIT 1", planID)
				if err != nil {
					return err
				}
				if hit != nil {
					return userErr(MsgPlanHasPayments)
				}
			}
		}
		p, err := GetPlan(c, planID)
		if err != nil {
			return err
		}
		if _, err := c.Exec("DELETE FROM plans WHERE id=?", planID); err != nil {
			return err
		}
		target := strconv.FormatInt(planID, 10)
		if p != nil {
			target = pyStr(p["name"])
		}
		return s.audit(c, actor, "plan.delete", target, "")
	})
}

var _ Gateway = (*gateway.Client)(nil)
