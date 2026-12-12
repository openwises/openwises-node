// Package aiaccess is the Go port of platform/app/ai_access.py: the
// authoritative per-request account/plan/key check shared by AI setup pages
// and the public API boundary (internal/modproxy).
//
// Every call reads one fresh snapshot from the platform SQLite database with
// the source's exact SQL; nothing is cached. Database, decoding and crypto
// failures surface only as ErrUnavailable (fail closed, no detail).
package aiaccess

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// ErrUnavailable is AccessUnavailable.
	ErrUnavailable = errors.New("AI access verification is temporarily unavailable.")
	// ErrAccessDenied matches every AccessDenied (DeniedError).
	ErrAccessDenied = errors.New("AI access is not allowed.")
	// ErrModelDenied matches a DeniedError with reason model_not_allowed.
	ErrModelDenied = errors.New("model_not_allowed")
	// ErrInvalidModel is InvalidModel.
	ErrInvalidModel = errors.New("A valid model is required.")
)

// DeniedError is AccessDenied(reason); ModelDenied has reason
// "model_not_allowed".
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "AI access is not allowed." }

// Is matches ErrAccessDenied, and ErrModelDenied for model_not_allowed.
func (e *DeniedError) Is(t error) bool {
	return t == ErrAccessDenied || (t == ErrModelDenied && e.Reason == "model_not_allowed")
}

func denied(r string) error { return &DeniedError{Reason: r} }

// KnownTools is KNOWN_TOOLS.
func KnownTools() []string { return []string{"claude", "codex"} }

type rng struct{ lo, hi rune }

// Python str.isspace (Unicode 15.1), used by str.strip()/str.split().
var spaceRanges = []rng{{0x9, 0xD}, {0x1C, 0x20}, {0x85, 0x85}, {0xA0, 0xA0}, {0x1680, 0x1680},
	{0x2000, 0x200A}, {0x2028, 0x2029}, {0x202F, 0x202F}, {0x205F, 0x205F}, {0x3000, 0x3000}}

func isSpace(r rune) bool {
	i := sort.Search(len(spaceRanges), func(i int) bool { return spaceRanges[i].hi >= r })
	return i < len(spaceRanges) && spaceRanges[i].lo <= r
}

// ValidateModel is validate_model. A string that is not valid UTF-8 (a
// lone surrogate in WTF-8 form, or raw bytes) is invalid.
func ValidateModel(model string) error {
	if !utf8.ValidString(model) {
		return ErrInvalidModel
	}
	blank := true
	for _, r := range model {
		if r < 32 || r == 127 {
			return ErrInvalidModel
		}
		if !isSpace(r) {
			blank = false
		}
	}
	if blank {
		return ErrInvalidModel
	}
	return nil
}

// PlanModels is users.plan_models: plan["models"].split().
func PlanModels(models string) []string {
	return strings.FieldsFunc(models, isSpace)
}

// ModelAllowed is model_allowed(plan, model) where models is the plan's
// "models" column value (string for TEXT; anything else is not a str).
func ModelAllowed(models any, model string) (bool, error) {
	if err := ValidateModel(model); err != nil {
		return false, err
	}
	s, ok := models.(string)
	if !ok {
		return false, ErrUnavailable
	}
	pats := PlanModels(s)
	if len(pats) == 0 {
		return true, nil
	}
	for _, p := range pats {
		ok, err := FnmatchCase(model, p)
		if err != nil {
			return false, ErrUnavailable
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// Unrestricted is the require_unrestricted_models test: no patterns, or
// any pattern made only of '*'.
func Unrestricted(models any) (bool, error) {
	s, ok := models.(string)
	if !ok {
		return false, ErrUnavailable
	}
	pats := PlanModels(s)
	if len(pats) == 0 {
		return true, nil
	}
	for _, p := range pats {
		if strings.Trim(p, "*") == "" {
			return true, nil
		}
	}
	return false, nil
}

// Decision is AccessDecision (safe metadata only, never a secret).
type Decision struct {
	Allowed     bool
	Reason      string
	UserID      *int64
	PlanID      *int64
	ExpiresAt   *int64
	UGroup      string
	KeyPresent  bool
	Concurrency *int64
}

// Querier is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// DecryptFunc is app.crypto.decrypt (AES-GCM, AAD "gateway-key").
type DecryptFunc func(blob []byte) (string, error)

const (
	readHead = "SELECT u.id AS user_id,u.status,u.expires_at,u.ugroup,u.plan_id," +
		" p.id AS resolved_plan_id,p.models,u.concurrency AS user_concurrency," +
		" p.concurrency AS plan_concurrency," +
		" CASE WHEN g.key_id IS NOT NULL AND length(trim(g.key_id))>0" +
		" AND length(g.secret_enc)>0 THEN 1 ELSE 0 END AS key_present"
	readTail = " FROM users u LEFT JOIN plans p ON p.id=u.plan_id" +
		" LEFT JOIN gateway_keys g ON g.user_id=u.id WHERE u.id=?"
	// ReadSQL is the exact ai_access._read SELECT.
	ReadSQL = readHead + readTail
	// ReadWithSecretSQL adds the ciphertext column.
	ReadWithSecretSQL = readHead + ", g.secret_enc" + readTail
)

// row is one _read result (sqlite3 values: int64, float64, string, []byte, nil).
type row struct {
	vals []any
}

func (r *row) get(i int) any { return r.vals[i] }

func read(ctx context.Context, q Querier, userID int64, withSecret bool) (*row, error) {
	if userID <= 0 {
		return nil, nil
	}
	query, n := ReadSQL, 10
	if withSecret {
		query, n = ReadWithSecretSQL, 11
	}
	rows, err := q.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return nil, ErrUnavailable
		}
		return nil, nil
	}
	vals := make([]any, n)
	ptrs := make([]any, n)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, ErrUnavailable
	}
	// sqlite3 decodes every TEXT value at fetch: invalid UTF-8 raises there.
	for _, v := range vals {
		if s, ok := v.(string); ok && !utf8.ValidString(s) {
			return nil, ErrUnavailable
		}
	}
	return &row{vals: vals}, nil
}

func intOrNil(v any) (*int64, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case int64:
		return &x, true
	}
	return nil, false
}

func pyBytesRepr(b []byte) string {
	q := byte('\'')
	if strings.IndexByte(string(b), '\'') >= 0 && strings.IndexByte(string(b), '"') < 0 {
		q = '"'
	}
	const hx = "0123456789abcdef"
	var sb strings.Builder
	sb.WriteString("b")
	sb.WriteByte(q)
	for _, c := range b {
		switch {
		case c == q || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c == '\t':
			sb.WriteString(`\t`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c < 0x20 || c >= 0x7f:
			sb.WriteString(`\x`)
			sb.WriteByte(hx[c>>4])
			sb.WriteByte(hx[c&15])
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte(q)
	return sb.String()
}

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
	}
	return true
}

func pyStrValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64) // repr subset adequate for metadata
	case []byte:
		return pyBytesRepr(x)
	}
	return ""
}

func decide(r *row, tool *string, now int64) (Decision, error) {
	if r == nil {
		return Decision{Reason: "account_missing"}, nil
	}
	exp, ok := intOrNil(r.get(2))
	if !ok {
		return Decision{}, ErrUnavailable
	}
	group := ""
	if g := r.get(3); truthy(g) {
		group = pyStrValue(g)
	}
	var cap *int64
	for _, i := range []int{7, 8} {
		c := r.get(i)
		if c == nil {
			continue
		}
		v, ok := c.(int64)
		if !ok || v < 0 {
			return Decision{}, ErrUnavailable
		}
		if v > 0 {
			cap = &v
			break
		}
	}
	uid, ok := r.get(0).(int64)
	if !ok {
		return Decision{}, ErrUnavailable
	}
	planID, ok := intOrNil(r.get(4))
	if !ok {
		return Decision{}, ErrUnavailable // a non-integer plan_id has no Go Decision form
	}
	kp, ok := r.get(9).(int64)
	if !ok {
		return Decision{}, ErrUnavailable
	}
	status, _ := r.get(1).(string)
	reason := "allowed"
	switch {
	case status != "active":
		reason = "inactive"
	case exp == nil || *exp <= now:
		reason = "expired"
	case r.get(5) == nil:
		reason = "plan_missing"
	case tool != nil && *tool != "codex" && *tool != "claude":
		reason = "tool_not_supported"
	case kp == 0:
		reason = "key_missing"
	}
	return Decision{Allowed: reason == "allowed", Reason: reason, UserID: &uid, PlanID: planID,
		ExpiresAt: exp, UGroup: group, KeyPresent: kp != 0, Concurrency: cap}, nil
}

// AccountAccess is account_access(user_id, tool).
func AccountAccess(ctx context.Context, q Querier, userID int64, tool *string, now int64) (Decision, error) {
	r, err := read(ctx, q, userID, false)
	if err != nil {
		return Decision{}, err
	}
	return decide(r, tool, now)
}

// AssertCurrentKey is assert_current_key(user_id, presented_key,
// requested_model, require_unrestricted_models=...) over one fresh snapshot.
// presented is the key as Python str encoded UTF-8.
func AssertCurrentKey(ctx context.Context, q Querier, userID int64, presented string, requestedModel *string,
	requireUnrestricted bool, decrypt DecryptFunc, now int64) (Decision, error) {
	if presented == "" {
		return Decision{}, denied("invalid_key")
	}
	r, err := read(ctx, q, userID, true)
	if err != nil {
		return Decision{}, err
	}
	d, err := decide(r, nil, now)
	if err != nil {
		return Decision{}, err
	}
	if !d.Allowed {
		return Decision{}, denied(d.Reason)
	}
	blob, isBlob := r.get(10).([]byte)
	if !isBlob || decrypt == nil {
		return Decision{}, ErrUnavailable // str ciphertext: TypeError in AESGCM
	}
	cur, err := decrypt(blob)
	if err != nil || cur == "" {
		return Decision{}, ErrUnavailable
	}
	if subtle.ConstantTimeCompare([]byte(cur), []byte(presented)) != 1 {
		return Decision{}, denied("invalid_key")
	}
	if requestedModel != nil {
		ok, err := ModelAllowed(r.get(6), *requestedModel)
		if err != nil {
			return Decision{}, err
		}
		if !ok {
			return Decision{}, denied("model_not_allowed")
		}
	}
	if requireUnrestricted {
		ok, err := Unrestricted(r.get(6))
		if err != nil {
			return Decision{}, err
		}
		if !ok {
			return Decision{}, denied("model_not_allowed")
		}
	}
	return d, nil
}
