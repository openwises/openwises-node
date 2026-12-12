// Package affiliate is the Go port of website/affiliate.py (Gitea main
// 8c3ebe9), the affiliate ledger for the software store: auto-enrollment
// with an 8-character referral code, /r/<code> click attribution (30-day
// cookie token), a permanent referrer link recorded at registration,
// one commission per referred user ever (first verified payment; a
// refund reversal does not release the slot), a hold window plus manual
// admin approval before payout, and external payout requests against a
// locked payout wallet verified by a PIN. Balances are always derived
// from the commission ledger, never stored as counters.
//
// Parity notes (deliberate adaptations, all unreachable from the
// ported call surface or from the golden fixtures):
//   - Setting with an unknown name returns an error; Python raises
//     KeyError. Internal callers only use the three known names.
//   - Python's int(str) accepts Unicode decimal digits and unbounded
//     values; pythonInt accepts ASCII digits (with Python's underscore
//     rule) and reports int64 overflow as a range failure.
//   - Python regex \d and \s are Unicode-aware; RE2 here uses ASCII
//     classes ([0-9], [^\s@] with ASCII \s), matching every realistic
//     address/PIN input.
//   - Python len() counts code points; the port counts runes where the
//     source truncates or length-checks strings.
//
// The package adds no enablement surface: like the Python original it
// never consults the store payment switch (that gate lives in the
// payment wiring layer), and PayPal is driven purely by the
// AFFILIATE_PAYPAL_* environment variables, exactly as in Python.
// Tests inject a scripted payout HTTP fake; no real provider call is
// ever made from tests.
package affiliate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// AccountsPort is the slice of the portal accounts store the affiliate
// ledger needs: the shared database handle, the clock, and the public
// origin used to build invite links (Python reads accounts.origin).
type AccountsPort interface {
	DB() *sql.DB
	Now() int64
	Origin() string
}

// Error mirrors Python AffiliateError.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

// PayoutUncertain mirrors Python AffiliatePayoutUncertain: a payout
// POST was issued but its outcome is unknown. Callers must park the
// request in 'uncertain', never release it back to a rejectable state.
type PayoutUncertain struct{ Msg string }

func (e *PayoutUncertain) Error() string { return e.Msg }

// NotSubmitted mirrors Python _PayoutNotSubmitted: only local control
// flow before the payout POST can establish this outcome.
type NotSubmitted struct{ Msg string }

func (e *NotSubmitted) Error() string { return e.Msg }

const (
	codeAlphabet   = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	clickTTL       = 30 * 86400
	inviteDailyCap = 20
	// pinBcryptCost matches bcrypt.gensalt()'s default rounds in the
	// Python source, so hashes are interchangeable both ways.
	pinBcryptCost = 12
)

var settingDefaults = map[string]string{
	"default_bp":       "300",
	"hold_days":        "30",
	"min_payout_cents": "1000",
}

var settingOrder = []string{"default_bp", "hold_days", "min_payout_cents"}

var schemaStmts = []string{
	`CREATE TABLE IF NOT EXISTS affiliates(
 user_id TEXT PRIMARY KEY,referral_code TEXT UNIQUE NOT NULL,
 commission_bp INTEGER,status TEXT NOT NULL DEFAULT 'active',
 payout_method TEXT,payout_address TEXT,payout_locked INTEGER NOT NULL DEFAULT 0,payout_locked_at INTEGER NOT NULL DEFAULT 0,
 pin_hash TEXT,pin_fails INTEGER NOT NULL DEFAULT 0,pin_locked_until INTEGER NOT NULL DEFAULT 0,
 created INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS affiliate_refs(
 referred_user TEXT PRIMARY KEY,affiliate_user TEXT NOT NULL,code TEXT NOT NULL,at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS affiliate_clicks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,affiliate_user TEXT NOT NULL,token TEXT UNIQUE NOT NULL,
 ip TEXT,ua TEXT,referrer TEXT,at INTEGER NOT NULL,converted_user TEXT)`,
	`CREATE TABLE IF NOT EXISTS affiliate_commissions(
 id INTEGER PRIMARY KEY AUTOINCREMENT,affiliate_user TEXT NOT NULL,referred_user TEXT NOT NULL,
 order_id TEXT UNIQUE NOT NULL,order_amount INTEGER NOT NULL,currency TEXT NOT NULL,
 pct_bp INTEGER NOT NULL,amount INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
 eligible_at INTEGER NOT NULL,created INTEGER NOT NULL,approved_at INTEGER,paid_at INTEGER,
 payout_request_id INTEGER,note TEXT)`,
	`CREATE TABLE IF NOT EXISTS affiliate_payout_requests(
 id INTEGER PRIMARY KEY AUTOINCREMENT,affiliate_user TEXT NOT NULL,amount INTEGER NOT NULL,
 currency TEXT NOT NULL,method TEXT NOT NULL,address TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
 created INTEGER NOT NULL,handled_at INTEGER,handled_by TEXT,note TEXT)`,
	`CREATE TABLE IF NOT EXISTS affiliate_settings(name TEXT PRIMARY KEY,value TEXT)`,
	`CREATE TABLE IF NOT EXISTS affiliate_invites(
 id INTEGER PRIMARY KEY AUTOINCREMENT,affiliate_user TEXT NOT NULL,email TEXT NOT NULL,at INTEGER NOT NULL)`,
	// Q33.a (Go-only, not in the Python original): the decision taken on
	// a referred user's FIRST verified payment. Once decided (a
	// commission, or no commission because the referrer was not active
	// then), no later payment of that user can earn a commission.
	`CREATE TABLE IF NOT EXISTS affiliate_first_payments(
 referred_user TEXT PRIMARY KEY,affiliate_user TEXT NOT NULL,order_id TEXT NOT NULL,outcome TEXT NOT NULL,at INTEGER NOT NULL)`,
	// Q33.b (Go-only): the one PayPal payout submission of a request,
	// written before the payouts POST and bound to the merchant, the
	// environment and the exact payload, so an unknown outcome is
	// reconciled against canonical PayPal facts and never POSTed again.
	`CREATE TABLE IF NOT EXISTS affiliate_payout_submissions(
 sender_batch_id TEXT PRIMARY KEY,request_id INTEGER NOT NULL UNIQUE,env TEXT NOT NULL,merchant TEXT NOT NULL,payload_sha256 TEXT NOT NULL,
 first_submit_at INTEGER NOT NULL,batch_id TEXT NOT NULL DEFAULT '',last_check_at INTEGER NOT NULL DEFAULT 0,last_result TEXT NOT NULL DEFAULT '',
 outcome TEXT NOT NULL DEFAULT '')`,
}

var (
	codeRe        = regexp.MustCompile(`\A[A-Z0-9]{8}\z`)
	paypalMailRe  = regexp.MustCompile(`\A[^\s@]+@[^\s@]+\.[^\s@]+\z`)
	cryptoAddrRe  = regexp.MustCompile(`\A[A-Za-z0-9:._-]{12,120}\z`)
	inviteMailRe  = regexp.MustCompile(`\A[^@\s]+@[^@\s]+\.[^@\s]+\z`)
	pinRe         = regexp.MustCompile(`\A[0-9]{6}\z`)
	payoutRefRe   = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,200}\z`)
	payoutFeeRe   = regexp.MustCompile(`\A(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?\z`)
	errInvalidInt = errors.New("invalid integer")
	errIntRange   = errors.New("integer out of range")
)

// pythonInt mirrors Python int(str) for the realistic input space:
// surrounding whitespace, an optional sign, ASCII digits, and single
// underscores between digits.
func pythonInt(s string) (int64, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, errInvalidInt
	}
	digits := t
	if t[0] == '+' || t[0] == '-' {
		digits = t[1:]
	}
	if digits == "" {
		return 0, errInvalidInt
	}
	for i := 0; i < len(digits); i++ {
		ch := digits[i]
		if ch == '_' {
			if i == 0 || i == len(digits)-1 || !isDigit(digits[i-1]) || !isDigit(digits[i+1]) {
				return 0, errInvalidInt
			}
			continue
		}
		if !isDigit(ch) {
			return 0, errInvalidInt
		}
	}
	v, err := strconv.ParseInt(strings.ReplaceAll(t, "_", ""), 10, 64)
	if err != nil {
		return 0, errIntRange
	}
	return v, nil
}

func isDigit(ch byte) bool { return ch >= '0' && ch <= '9' }

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func pinDigest(pin string) []byte {
	sum := sha256.Sum256([]byte(pin))
	return []byte(hex.EncodeToString(sum[:]))
}

func hashPIN(pin string) (string, error) {
	h, err := bcrypt.GenerateFromPassword(pinDigest(pin), pinBcryptCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// pinMatches mirrors Python _pin_ok: any malformed stored hash is a
// non-match, never an error.
func pinMatches(pin, hashed string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hashed), pinDigest(pin)) == nil
}

// Affiliate mirrors one row of affiliates (Python dict(row)).
type Affiliate struct {
	UserID         string
	ReferralCode   string
	CommissionBP   *int64
	Status         string
	PayoutMethod   *string
	PayoutAddress  *string
	PayoutLocked   int64
	PayoutLockedAt int64
	PINHash        *string
	PINFails       int64
	PINLockedUntil int64
	Created        int64
}

// Commission mirrors one row of affiliate_commissions.
type Commission struct {
	ID              int64
	AffiliateUser   string
	ReferredUser    string
	OrderID         string
	OrderAmount     int64
	Currency        string
	PctBP           int64
	Amount          int64
	Status          string
	EligibleAt      int64
	Created         int64
	ApprovedAt      *int64
	PaidAt          *int64
	PayoutRequestID *int64
	Note            *string
}

// PayoutRequest mirrors one row of affiliate_payout_requests.
type PayoutRequest struct {
	ID            int64
	AffiliateUser string
	Amount        int64
	Currency      string
	Method        string
	Address       string
	Status        string
	Created       int64
	HandledAt     *int64
	HandledBy     *string
	Note          *string
}

// Summary mirrors the Python summary() dict.
type Summary struct {
	Earned   int64
	Pending  int64
	Approved int64
	InPayout int64
	Paid     int64
	Clicks   int64
	Signups  int64
	Eligible int64
}

// ReferredUser mirrors one row of referred_users().
type ReferredUser struct {
	At    int64
	Email string
}

// Invite mirrors one row of invites().
type Invite struct {
	Email string
	At    int64
}

// AdminAffiliate is an affiliates row joined with the account email
// plus derived signups/earned figures.
type AdminAffiliate struct {
	Affiliate
	Email   string
	Signups int64
	Earned  int64
}

// AdminCommission is a commissions row with both account emails.
type AdminCommission struct {
	Commission
	AffiliateEmail string
	ReferredEmail  string
}

// AdminPayoutRequest is a payout_requests row with the account email.
type AdminPayoutRequest struct {
	PayoutRequest
	Email string
}

// OrderFact mirrors the payment-fact mapping Python accrue() consumes
// (keys owner_id, id, amount, currency).
type OrderFact struct {
	OwnerID  string
	ID       string
	Amount   int64
	Currency string
}

// Service is the affiliate ledger. Construct with NewService.
type Service struct {
	a                      AccountsPort
	http                   PayoutHTTP
	softwareLedgerRequired atomic.Bool

	// SameDevice (optional) reports that two accounts share a device
	// or mailbox; such a referral is not attributed (no commission for
	// referring oneself). nil = no device check.
	SameDevice func(ctx context.Context, conn *sql.Conn, a, b string) (bool, error)
}

// NewService creates the service and ensures the affiliate schema,
// exactly like AffiliateService.__init__. A nil payoutHTTP selects the
// real HTTP implementation; tests always inject a scripted fake.
func NewService(a AccountsPort, payoutHTTP PayoutHTTP) (*Service, error) {
	s := &Service{a: a, http: payoutHTTP}
	if s.http == nil {
		s.http = httpJSON
	}
	conn, err := a.DB().Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	for _, stmt := range schemaStmts {
		if _, err := conn.ExecContext(context.Background(), stmt); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Service) conn(ctx context.Context) (*sql.Conn, error) {
	return s.a.DB().Conn(ctx)
}

// tx runs fn inside BEGIN (or BEGIN IMMEDIATE) on a dedicated
// connection, rolling back when fn returns an error — the same shape
// as Python's `with accounts.db()` blocks that execute BEGIN
// IMMEDIATE explicitly.
func (s *Service) tx(ctx context.Context, immediate bool, fn func(*sql.Conn) error) error {
	conn, err := s.conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return txOn(ctx, conn, immediate, fn)
}

func txOn(ctx context.Context, conn *sql.Conn, immediate bool, fn func(*sql.Conn) error) error {
	begin := "BEGIN"
	if immediate {
		begin = "BEGIN IMMEDIATE"
	}
	if _, err := conn.ExecContext(ctx, begin); err != nil {
		return err
	}
	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	_, err := conn.ExecContext(ctx, "COMMIT")
	return err
}

// ---------- row scanning ----------

const affiliateCols = "user_id,referral_code,commission_bp,status,payout_method,payout_address,payout_locked,payout_locked_at,pin_hash,pin_fails,pin_locked_until,created"

type scanner interface{ Scan(dest ...any) error }

func scanAffiliate(sc scanner) (*Affiliate, error) {
	var a Affiliate
	var bp sql.NullInt64
	var method, address, pinHash sql.NullString
	err := sc.Scan(&a.UserID, &a.ReferralCode, &bp, &a.Status, &method, &address,
		&a.PayoutLocked, &a.PayoutLockedAt, &pinHash, &a.PINFails, &a.PINLockedUntil, &a.Created)
	if err != nil {
		return nil, err
	}
	if bp.Valid {
		v := bp.Int64
		a.CommissionBP = &v
	}
	if method.Valid {
		v := method.String
		a.PayoutMethod = &v
	}
	if address.Valid {
		v := address.String
		a.PayoutAddress = &v
	}
	if pinHash.Valid {
		v := pinHash.String
		a.PINHash = &v
	}
	return &a, nil
}

func affiliateBy(ctx context.Context, q queryer, where string, arg any) (*Affiliate, error) {
	row := q.QueryRowContext(ctx, "SELECT "+affiliateCols+" FROM affiliates WHERE "+where, arg)
	a, err := scanAffiliate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func affiliateByUser(ctx context.Context, q queryer, uid string) (*Affiliate, error) {
	return affiliateBy(ctx, q, "user_id=?", uid)
}

func byCode(ctx context.Context, q queryer, code string) (*Affiliate, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !codeRe.MatchString(code) {
		return nil, nil
	}
	return affiliateBy(ctx, q, "referral_code=?", code)
}

const commissionCols = "id,affiliate_user,referred_user,order_id,order_amount,currency,pct_bp,amount,status,eligible_at,created,approved_at,paid_at,payout_request_id,note"

func scanCommission(sc scanner) (*Commission, error) {
	var m Commission
	var approvedAt, paidAt, prID sql.NullInt64
	var note sql.NullString
	err := sc.Scan(&m.ID, &m.AffiliateUser, &m.ReferredUser, &m.OrderID, &m.OrderAmount,
		&m.Currency, &m.PctBP, &m.Amount, &m.Status, &m.EligibleAt, &m.Created,
		&approvedAt, &paidAt, &prID, &note)
	if err != nil {
		return nil, err
	}
	if approvedAt.Valid {
		v := approvedAt.Int64
		m.ApprovedAt = &v
	}
	if paidAt.Valid {
		v := paidAt.Int64
		m.PaidAt = &v
	}
	if prID.Valid {
		v := prID.Int64
		m.PayoutRequestID = &v
	}
	if note.Valid {
		v := note.String
		m.Note = &v
	}
	return &m, nil
}

func scanCommissions(rows *sql.Rows) ([]*Commission, error) {
	defer rows.Close()
	var out []*Commission
	for rows.Next() {
		m, err := scanCommission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

const payoutRequestCols = "id,affiliate_user,amount,currency,method,address,status,created,handled_at,handled_by,note"

func scanPayoutRequest(sc scanner) (*PayoutRequest, error) {
	var r PayoutRequest
	var handledAt sql.NullInt64
	var handledBy, note sql.NullString
	err := sc.Scan(&r.ID, &r.AffiliateUser, &r.Amount, &r.Currency, &r.Method, &r.Address,
		&r.Status, &r.Created, &handledAt, &handledBy, &note)
	if err != nil {
		return nil, err
	}
	if handledAt.Valid {
		v := handledAt.Int64
		r.HandledAt = &v
	}
	if handledBy.Valid {
		v := handledBy.String
		r.HandledBy = &v
	}
	if note.Valid {
		v := note.String
		r.Note = &v
	}
	return &r, nil
}

func scanPayoutRequests(rows *sql.Rows) ([]*PayoutRequest, error) {
	defer rows.Close()
	var out []*PayoutRequest
	for rows.Next() {
		r, err := scanPayoutRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func payoutRequestByID(ctx context.Context, q queryer, id int64) (*PayoutRequest, error) {
	row := q.QueryRowContext(ctx, "SELECT "+payoutRequestCols+" FROM affiliate_payout_requests WHERE id=?", id)
	r, err := scanPayoutRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// ---------- settings ----------

// Setting returns the stored value or the built-in default. Python
// raises KeyError for an unknown name; the port returns an error.
func (s *Service) Setting(ctx context.Context, name string) (string, error) {
	var v string
	err := s.a.DB().QueryRowContext(ctx, "SELECT value FROM affiliate_settings WHERE name=?", name).Scan(&v)
	if err == nil {
		return v, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	d, ok := settingDefaults[name]
	if !ok {
		return "", fmt.Errorf("affiliate: unknown setting %q", name)
	}
	return d, nil
}

func (s *Service) settingInt(ctx context.Context, name string) (int64, error) {
	raw, err := s.Setting(ctx, name)
	if err != nil {
		return 0, err
	}
	return pythonInt(raw)
}

// Settings returns the three settings as integers.
func (s *Service) Settings(ctx context.Context) (map[string]int64, error) {
	out := make(map[string]int64, len(settingOrder))
	for _, k := range settingOrder {
		v, err := s.settingInt(ctx, k)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// SaveSettings validates the whole form before writing anything, in
// the same order and with the same messages as Python.
func (s *Service) SaveSettings(ctx context.Context, form map[string]string) error {
	specs := []struct {
		name   string
		lo, hi int64
	}{{"default_bp", 0, 10000}, {"hold_days", 0, 365}, {"min_payout_cents", 0, 100000000}}
	values := make(map[string]string, len(specs))
	for _, sp := range specs {
		v, err := pythonInt(form[sp.name])
		if err == errIntRange {
			return &Error{Msg: "Affiliate setting out of range: " + sp.name}
		}
		if err != nil {
			return &Error{Msg: "Invalid affiliate setting: " + sp.name}
		}
		if v < sp.lo || v > sp.hi {
			return &Error{Msg: "Affiliate setting out of range: " + sp.name}
		}
		values[sp.name] = strconv.FormatInt(v, 10)
	}
	return s.tx(ctx, false, func(conn *sql.Conn) error {
		for _, k := range settingOrder {
			if _, err := conn.ExecContext(ctx, "INSERT INTO affiliate_settings VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", k, values[k]); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---------- enrollment ----------

func randomCode() (string, error) {
	var b strings.Builder
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(codeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

func (s *Service) newCode(ctx context.Context, conn *sql.Conn) (string, error) {
	for {
		code, err := randomCode()
		if err != nil {
			return "", err
		}
		var one int
		err = conn.QueryRowContext(ctx, "SELECT 1 FROM affiliates WHERE referral_code=?", code).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return code, nil
		}
		if err != nil {
			return "", err
		}
	}
}

// ForUser returns the user's affiliate row, creating it with a fresh
// referral code when missing (auto-enrollment).
func (s *Service) ForUser(ctx context.Context, uid string) (*Affiliate, error) {
	conn, err := s.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	row, err := affiliateByUser(ctx, conn, uid)
	if err != nil || row != nil {
		return row, err
	}
	code, err := s.newCode(ctx, conn)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO affiliates(user_id,referral_code,created) VALUES(?,?,?)", uid, code, s.a.Now()); err != nil {
		return nil, err
	}
	return affiliateByUser(ctx, conn, uid)
}

// ByCode resolves a referral code (trimmed, upper-cased, exactly 8
// alphabet/digit characters) or returns nil.
func (s *Service) ByCode(ctx context.Context, code string) (*Affiliate, error) {
	return byCode(ctx, s.a.DB(), code)
}

// Record returns the user's affiliate row without creating it.
func (s *Service) Record(ctx context.Context, uid string) (*Affiliate, error) {
	return affiliateByUser(ctx, s.a.DB(), uid)
}

// ---------- attribution ----------

func newClickToken() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// RecordClick records a /r/<code> click and returns its token, or ""
// when the code does not resolve to an active affiliate.
func (s *Service) RecordClick(ctx context.Context, code, ip, ua, referrer string) (string, error) {
	aff, err := s.ByCode(ctx, code)
	if err != nil {
		return "", err
	}
	if aff == nil || aff.Status != "active" {
		return "", nil
	}
	token, err := newClickToken()
	if err != nil {
		return "", err
	}
	_, err = s.a.DB().ExecContext(ctx,
		"INSERT INTO affiliate_clicks(affiliate_user,token,ip,ua,referrer,at) VALUES(?,?,?,?,?,?)",
		aff.UserID, token, truncRunes(ip, 64), truncRunes(ua, 200), truncRunes(referrer, 200), s.a.Now())
	if err != nil {
		return "", err
	}
	return token, nil
}

// Attribute records the permanent referrer for a freshly registered
// account. Only accounts created in the last hour can be attributed,
// and only once.
func (s *Service) Attribute(ctx context.Context, email, code, clickToken string) (bool, error) {
	result := false
	err := s.tx(ctx, false, func(conn *sql.Conn) error {
		addr := strings.ToLower(strings.TrimSpace(email))
		var acctID string
		var created int64
		err := conn.QueryRowContext(ctx, "SELECT id,created FROM accounts WHERE email=?", addr).Scan(&acctID, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if s.a.Now()-created > 3600 {
			return nil
		}
		var one int
		err = conn.QueryRowContext(ctx, "SELECT 1 FROM affiliate_refs WHERE referred_user=?", acctID).Scan(&one)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var aff *Affiliate
		var clickID sql.NullInt64
		if clickToken != "" {
			var cid int64
			var clickAff string
			err := conn.QueryRowContext(ctx, "SELECT id,affiliate_user FROM affiliate_clicks WHERE token=? AND at>=?",
				clickToken, s.a.Now()-clickTTL).Scan(&cid, &clickAff)
			if err == nil {
				clickID = sql.NullInt64{Int64: cid, Valid: true}
				row, err := affiliateByUser(ctx, conn, clickAff)
				if err != nil {
					return err
				}
				if row != nil {
					aff = row
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if aff == nil && code != "" {
			row, err := byCode(ctx, conn, code)
			if err != nil {
				return err
			}
			if row != nil {
				aff = row
			}
		}
		if aff == nil || aff.Status != "active" || aff.UserID == acctID {
			return nil
		}
		if s.SameDevice != nil {
			if same, err := s.SameDevice(ctx, conn, aff.UserID, acctID); err != nil {
				return err
			} else if same {
				return nil
			}
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO affiliate_refs VALUES(?,?,?,?)",
			acctID, aff.UserID, aff.ReferralCode, s.a.Now()); err != nil {
			return err
		}
		if clickID.Valid {
			if _, err := conn.ExecContext(ctx, "UPDATE affiliate_clicks SET converted_user=? WHERE id=?",
				acctID, clickID.Int64); err != nil {
				return err
			}
		}
		result = true
		return nil
	})
	return result, err
}

// ReferrerOf returns the permanent referrer of a user, if any.
func (s *Service) ReferrerOf(ctx context.Context, uid string) (string, bool, error) {
	var aff string
	err := s.a.DB().QueryRowContext(ctx, "SELECT affiliate_user FROM affiliate_refs WHERE referred_user=?", uid).Scan(&aff)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return aff, true, nil
}

// ---------- commissions ----------

func (s *Service) accrueRow(ctx context.Context, conn *sql.Conn, ownerID, orderID string, amount int64, currency string) (bool, error) {
	source, sourceErr := s.softwareSourceFor(ctx, conn, ownerID, orderID, s.a.Now())
	if sourceErr != nil {
		return false, sourceErr
	}
	if source.canonicalTier {
		return false, nil
	}
	if !source.legacy && (!source.valid || source.amount != amount || source.currency != currency) {
		// Persist a fixed first decision so one old orphan/review fact cannot starve
		// the reconciliation queue or allow a later payment to claim a second slot.
		first, e := firstPayment(ctx, conn, ownerID, orderID)
		if e != nil {
			return false, e
		}
		var recorded int
		e = conn.QueryRowContext(ctx, `SELECT 1 FROM central_payment_facts WHERE owner_id=? AND order_id=? LIMIT 1`, ownerID, orderID).Scan(&recorded)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return false, e
		}
		if first && (source.paid || e == nil) {
			outcome := "source_review"
			if source.terminal {
				outcome = "payment_reversed"
			}
			_, e = conn.ExecContext(ctx, `INSERT OR IGNORE INTO affiliate_first_payments(referred_user,affiliate_user,order_id,outcome,at) SELECT referred_user,affiliate_user,?,?,? FROM affiliate_refs WHERE referred_user=?`, orderID, outcome, s.a.Now(), ownerID)
			if e != nil {
				return false, e
			}
		}
		return false, nil
	}
	if amount <= 0 || amount > math.MaxInt64/10000 {
		return false, &Error{Msg: "Invalid commission amount."}
	}
	var one int
	err := conn.QueryRowContext(ctx, "SELECT 1 FROM affiliate_commissions WHERE order_id=?", orderID).Scan(&one)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// One-time: one commission per referred user, ever. A reversal does
	// not release the slot.
	err = conn.QueryRowContext(ctx, "SELECT 1 FROM affiliate_commissions WHERE referred_user=?", ownerID).Scan(&one)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	var affUser string
	err = conn.QueryRowContext(ctx, "SELECT affiliate_user FROM affiliate_refs WHERE referred_user=?", ownerID).Scan(&affUser)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Q33.a: only the referred user's FIRST payment decides the slot.
	// A first payment declined because the referrer was not active
	// stays declined: a later payment (direct Accrue or Reconcile)
	// after the referrer is reactivated earns nothing.
	var decidedOrder, outcome, decidedAffiliate string
	err = conn.QueryRowContext(ctx, "SELECT order_id,outcome,affiliate_user FROM affiliate_first_payments WHERE referred_user=?", ownerID).Scan(&decidedOrder, &outcome, &decidedAffiliate)
	if err == nil {
		if source.legacy || decidedOrder != orderID || outcome != "source_review" || decidedAffiliate != affUser {
			return false, nil
		}
		// Keep the decision until its same-order replacement commits. A failed
		// earliest-payment proof must never delete the permanent owner slot.
		err = sql.ErrNoRows
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	first, err := firstPayment(ctx, conn, ownerID, orderID)
	if err != nil || !first {
		// An earlier payment exists; it decides the slot when it is
		// processed (Reconcile walks the facts oldest first).
		return false, err
	}
	aff, err := affiliateByUser(ctx, conn, affUser)
	if err != nil {
		return false, err
	}
	if aff == nil || aff.Status != "active" || aff.UserID == ownerID {
		_, err := conn.ExecContext(ctx, "INSERT INTO affiliate_first_payments VALUES(?,?,?,?,?) ON CONFLICT(referred_user) DO UPDATE SET outcome=excluded.outcome,at=excluded.at WHERE affiliate_first_payments.order_id=excluded.order_id AND affiliate_first_payments.affiliate_user=excluded.affiliate_user AND affiliate_first_payments.outcome='source_review'", ownerID, affUser, orderID, "referrer_inactive", s.a.Now())
		return false, err
	}
	var bp int64
	if aff.CommissionBP != nil {
		bp = *aff.CommissionBP
	} else {
		v, err := s.settingInt(ctx, "default_bp")
		if err != nil {
			return false, err
		}
		bp = v
	}
	now := s.a.Now()
	holdDays, err := s.settingInt(ctx, "hold_days")
	if err != nil {
		return false, err
	}
	if bp < 0 || bp > 10000 || holdDays < 0 || holdDays > 36500 {
		return false, &Error{Msg: "Invalid commission terms."}
	}
	_, err = conn.ExecContext(ctx,
		"INSERT INTO affiliate_commissions(affiliate_user,referred_user,order_id,order_amount,currency,pct_bp,amount,eligible_at,created) VALUES(?,?,?,?,?,?,?,?,?)",
		aff.UserID, ownerID, orderID, amount, currency, bp, amount*bp/10000, now+holdDays*86400, now)
	if err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO affiliate_first_payments VALUES(?,?,?,?,?) ON CONFLICT(referred_user) DO UPDATE SET outcome=excluded.outcome,at=excluded.at WHERE affiliate_first_payments.order_id=excluded.order_id AND affiliate_first_payments.affiliate_user=excluded.affiliate_user AND affiliate_first_payments.outcome='source_review'", ownerID, aff.UserID, orderID, "commission", now); err != nil {
		return false, err
	}
	return true, nil
}

// firstPayment is the earliest-fact proof: when the verified payment
// facts table exists, orderID must be the owner's earliest payment
// (no fact of another order of the same owner strictly before this
// order's first fact; an order not in the facts yet is first only when
// the owner has no fact at all). Without the facts table the caller's
// fact is taken as given (Python parity).
func firstPayment(ctx context.Context, conn queryer, ownerID, orderID string) (bool, error) {
	var one int
	// When the strong ledger exists, an earlier authenticated receipt cannot
	// disappear from first-payment ordering merely because projection/accrual
	// was delayed, the payment was refunded, or it needs manual review.
	var orderKind string
	pe := conn.QueryRowContext(ctx, `SELECT type FROM main.sqlite_master WHERE name='central_payment_orders'`).Scan(&orderKind)
	if pe != nil && !errors.Is(pe, sql.ErrNoRows) {
		return false, pe
	}
	if pe == nil {
		if orderKind != "table" {
			return false, &Error{Msg: "Software payment ledger requires review."}
		}
		var paidAt sql.NullInt64
		if e := conn.QueryRowContext(ctx, `SELECT MIN(created) FROM central_payment_receipts WHERE order_id=?`, orderID).Scan(&paidAt); e != nil {
			return false, e
		}
		if paidAt.Valid {
			e := conn.QueryRowContext(ctx, `SELECT 1 FROM central_payment_receipts r JOIN central_payment_orders o ON o.id=r.order_id WHERE o.owner_id=? AND o.id<>? AND r.created<? LIMIT 1`, ownerID, orderID, paidAt.Int64).Scan(&one)
			if e == nil {
				return false, nil
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return false, e
			}
		}
	}

	err := conn.QueryRowContext(ctx, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='central_payment_facts'").Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var at sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT MIN(created) FROM central_payment_facts WHERE owner_id=? AND order_id=?", ownerID, orderID).Scan(&at); err != nil {
		return false, err
	}
	if at.Valid {
		err = conn.QueryRowContext(ctx, "SELECT 1 FROM central_payment_facts WHERE owner_id=? AND order_id<>? AND created<? LIMIT 1", ownerID, orderID, at.Int64).Scan(&one)
	} else {
		err = conn.QueryRowContext(ctx, "SELECT 1 FROM central_payment_facts WHERE owner_id=? AND order_id<>? LIMIT 1", ownerID, orderID).Scan(&one)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return false, err
}

// Accrue records the commission for one verified payment fact, inside
// a BEGIN IMMEDIATE block like Python.
func (s *Service) Accrue(ctx context.Context, order OrderFact) (bool, error) {
	result := false
	err := s.tx(ctx, true, func(conn *sql.Conn) error {
		ok, err := s.accrueRow(ctx, conn, order.OwnerID, order.ID, order.Amount, order.Currency)
		result = ok
		return err
	})
	return result, err
}

// Reconcile backfills commissions from verified payment facts
// (self-healing if a settle-time hook was missed).
func (s *Service) Reconcile(ctx context.Context, limit int64) (int64, error) {
	if limit < 1 || limit > 10000 {
		return 0, &Error{Msg: "Invalid reconciliation limit."}
	}
	conn, err := s.conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var one int
	err = conn.QueryRowContext(ctx, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='central_payment_facts'").Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var made int64
	err = txOn(ctx, conn, true, func(conn *sql.Conn) error {
		// Fresh owners and held SAME-order reviews have independent round-robin
		// budgets. A bad earliest receipt/fact must not monopolize LIMIT forever.
		for _, review := range []bool{false, true} {
			key := "_software_reconcile_cursor_v1"
			filter := `AND NOT EXISTS(SELECT 1 FROM affiliate_first_payments d WHERE d.referred_user=f.owner_id) `
			if review {
				key = "_software_review_cursor_v1"
				filter = `AND EXISTS(SELECT 1 FROM affiliate_first_payments d WHERE d.referred_user=f.owner_id AND d.order_id=f.order_id AND d.outcome='source_review') `
			}
			cursor := ""
			e := conn.QueryRowContext(ctx, `SELECT value FROM affiliate_settings WHERE name=?`, key).Scan(&cursor)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			var facts []OrderFact
			for attempt := 0; attempt < 2; attempt++ {
				rows, e := conn.QueryContext(ctx, `SELECT f.owner_id,f.order_id,f.amount,f.currency FROM central_payment_facts f WHERE f.owner_id>? AND EXISTS(SELECT 1 FROM affiliate_refs r WHERE r.referred_user=f.owner_id) AND NOT EXISTS(SELECT 1 FROM affiliate_commissions c WHERE c.referred_user=f.owner_id) `+filter+`ORDER BY f.owner_id,f.created,f.order_id LIMIT ?`, cursor, limit)
				if e != nil {
					return e
				}
				for rows.Next() {
					var f OrderFact
					if e = rows.Scan(&f.OwnerID, &f.ID, &f.Amount, &f.Currency); e != nil {
						rows.Close()
						return e
					}
					facts = append(facts, f)
				}
				if e = rows.Err(); e != nil {
					rows.Close()
					return e
				}
				rows.Close()
				if len(facts) > 0 || cursor == "" {
					break
				}
				cursor = ""
			}
			for _, f := range facts {
				ok, e := s.accrueRow(ctx, conn, f.OwnerID, f.ID, f.Amount, f.Currency)
				if e != nil {
					return e
				}
				if ok {
					made++
				}
				cursor = f.OwnerID
			}
			if _, e = conn.ExecContext(ctx, `INSERT INTO affiliate_settings(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, key, cursor); e != nil {
				return e
			}
		}
		return nil
	})
	return made, err
}

// ReverseOrder reverses a commission after a refund. It refuses when
// the commission is already inside a payout request.
func (s *Service) ReverseOrder(ctx context.Context, orderID, note string) (bool, error) {
	result := false
	err := s.tx(ctx, true, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE order_id=?", orderID)
		m, err := scanCommission(row)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if m.Status == "reversed" || m.PayoutRequestID != nil {
			return nil
		}
		if _, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET status='reversed',note=? WHERE id=?", note, m.ID); err != nil {
			return err
		}
		result = true
		return nil
	})
	return result, err
}

// ---------- derived figures ----------

// Summary derives the user's figures from the commission ledger.
func (s *Service) Summary(ctx context.Context, uid string) (*Summary, error) {
	if _, err := s.ForUser(ctx, uid); err != nil {
		return nil, err
	}
	conn, err := s.conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	total := func(where string, args ...any) (int64, error) {
		var v int64
		full := append([]any{uid}, args...)
		err := conn.QueryRowContext(ctx, "SELECT COALESCE(SUM(amount),0) FROM affiliate_commissions WHERE affiliate_user=? AND "+where, full...).Scan(&v)
		return v, err
	}
	var out Summary
	if out.Earned, err = total("status!='reversed'"); err != nil {
		return nil, err
	}
	if out.Pending, err = total("status='pending'"); err != nil {
		return nil, err
	}
	if out.Approved, err = total("status='approved'"); err != nil {
		return nil, err
	}
	if out.InPayout, err = total("status='paid' AND paid_at IS NULL"); err != nil {
		return nil, err
	}
	if out.Paid, err = total("status='paid' AND paid_at IS NOT NULL"); err != nil {
		return nil, err
	}
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM affiliate_clicks WHERE affiliate_user=?", uid).Scan(&out.Clicks); err != nil {
		return nil, err
	}
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM affiliate_refs WHERE affiliate_user=?", uid).Scan(&out.Signups); err != nil {
		return nil, err
	}
	if out.Eligible, err = total("status='approved' AND eligible_at<=?", s.a.Now()); err != nil {
		return nil, err
	}
	return &out, nil
}

// Commissions lists the user's commissions, newest first.
func (s *Service) Commissions(ctx context.Context, uid string, limit int64) ([]*Commission, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT "+commissionCols+" FROM affiliate_commissions WHERE affiliate_user=? ORDER BY created DESC LIMIT ?", uid, limit)
	if err != nil {
		return nil, err
	}
	return scanCommissions(rows)
}

// ReferredUsers lists referred accounts with their emails.
func (s *Service) ReferredUsers(ctx context.Context, uid string) ([]*ReferredUser, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT r.at,ac.email FROM affiliate_refs r JOIN accounts ac ON ac.id=r.referred_user WHERE r.affiliate_user=? ORDER BY r.at DESC", uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ReferredUser
	for rows.Next() {
		var r ReferredUser
		if err := rows.Scan(&r.At, &r.Email); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// ---------- payout wallet & PIN ----------

// SaveWallet stores the payout destination after the Python
// validation sequence (locked first, then per-method checks, then the
// method whitelist).
func (s *Service) SaveWallet(ctx context.Context, uid, method, address string) error {
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return err
	}
	if aff.PayoutLocked != 0 {
		return &Error{Msg: "Payout wallet is locked; ask an admin to unlock it."}
	}
	address = strings.TrimSpace(address)
	if method == "paypal" && !paypalMailRe.MatchString(address) {
		return &Error{Msg: "PayPal payout needs a valid email address."}
	}
	if method == "crypto" && !cryptoAddrRe.MatchString(address) {
		return &Error{Msg: "Crypto payout needs a valid address (chain:address)."}
	}
	if method == "bank" && utf8.RuneCountInString(address) < 8 {
		return &Error{Msg: "Bank payout details look incomplete."}
	}
	if method != "paypal" && method != "crypto" && method != "bank" {
		return &Error{Msg: "Choose a payout method."}
	}
	_, err = s.a.DB().ExecContext(ctx, "UPDATE affiliates SET payout_method=?,payout_address=? WHERE user_id=?", method, address, uid)
	return err
}

// LockWallet freezes the saved payout destination.
func (s *Service) LockWallet(ctx context.Context, uid string) error {
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return err
	}
	if aff.PayoutMethod == nil || *aff.PayoutMethod == "" || aff.PayoutAddress == nil || *aff.PayoutAddress == "" {
		return &Error{Msg: "Save a payout wallet before locking it."}
	}
	_, err = s.a.DB().ExecContext(ctx, "UPDATE affiliates SET payout_locked=1,payout_locked_at=? WHERE user_id=?", s.a.Now(), uid)
	return err
}

// UnlockWallet clears the lock (admin action; no enrollment side
// effects, exactly like Python).
func (s *Service) UnlockWallet(ctx context.Context, targetUID string) error {
	_, err := s.a.DB().ExecContext(ctx, "UPDATE affiliates SET payout_locked=0 WHERE user_id=?", targetUID)
	return err
}

// SetPIN sets (or rotates, given the current PIN) the 6-digit payout
// PIN and clears the failure counters.
func (s *Service) SetPIN(ctx context.Context, uid, pin, current string) error {
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return err
	}
	if aff.PINHash != nil && !pinMatches(current, *aff.PINHash) {
		return &Error{Msg: "Current PIN is incorrect."}
	}
	if !pinRe.MatchString(pin) {
		return &Error{Msg: "PIN must be 6 digits."}
	}
	h, err := hashPIN(pin)
	if err != nil {
		return err
	}
	_, err = s.a.DB().ExecContext(ctx, "UPDATE affiliates SET pin_hash=?,pin_fails=0,pin_locked_until=0 WHERE user_id=?", h, uid)
	return err
}

func (s *Service) checkPIN(ctx context.Context, aff *Affiliate, pin string) error {
	now := s.a.Now()
	if aff.PINLockedUntil > now {
		return &Error{Msg: "PIN is temporarily locked; try again later."}
	}
	if aff.PINHash == nil {
		return &Error{Msg: "Set a payout PIN first."}
	}
	if pinMatches(pin, *aff.PINHash) {
		_, err := s.a.DB().ExecContext(ctx, "UPDATE affiliates SET pin_fails=0 WHERE user_id=?", aff.UserID)
		return err
	}
	fails := aff.PINFails + 1
	lockedUntil := int64(0)
	if fails >= 5 {
		lockedUntil = now + 900
	}
	if _, err := s.a.DB().ExecContext(ctx, "UPDATE affiliates SET pin_fails=?,pin_locked_until=? WHERE user_id=?",
		fails, lockedUntil, aff.UserID); err != nil {
		return err
	}
	return &Error{Msg: "PIN is incorrect."}
}

// ---------- invitations ----------

// Invite records an invitation email (daily-capped, counted and
// inserted inside one BEGIN IMMEDIATE block) and returns the invite
// link.
func (s *Service) Invite(ctx context.Context, uid, emailAddr string) (string, error) {
	addr := strings.ToLower(strings.TrimSpace(emailAddr))
	if utf8.RuneCountInString(addr) > 254 || !inviteMailRe.MatchString(addr) {
		return "", &Error{Msg: "Enter a valid email address."}
	}
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return "", err
	}
	if aff.Status != "active" {
		return "", &Error{Msg: "This affiliate account is suspended."}
	}
	now := s.a.Now()
	dayStart := now - now%86400
	err = s.tx(ctx, true, func(conn *sql.Conn) error {
		var sent int64
		if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM affiliate_invites WHERE affiliate_user=? AND at>=?", uid, dayStart).Scan(&sent); err != nil {
			return err
		}
		if sent >= inviteDailyCap {
			return &Error{Msg: "Daily invitation limit reached. Try again tomorrow."}
		}
		_, err := conn.ExecContext(ctx, "INSERT INTO affiliate_invites(affiliate_user,email,at) VALUES(?,?,?)", uid, addr, now)
		return err
	})
	if err != nil {
		return "", err
	}
	return s.a.Origin() + "/r/" + aff.ReferralCode, nil
}

// Invites lists the user's invitations, newest first (max 50).
func (s *Service) Invites(ctx context.Context, uid string) ([]*Invite, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT email,at FROM affiliate_invites WHERE affiliate_user=? ORDER BY at DESC LIMIT 50", uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Invite
	for rows.Next() {
		var inv Invite
		if err := rows.Scan(&inv.Email, &inv.At); err != nil {
			return nil, err
		}
		out = append(out, &inv)
	}
	return out, rows.Err()
}

// ---------- payout requests ----------

// RequestPayout bundles every eligible approved commission into one
// payout request against the locked wallet. When no commission is
// eligible but a request is already in flight (pending, processing or
// uncertain), that request's id is returned — the same balance never
// opens a second payout.
func (s *Service) RequestPayout(ctx context.Context, uid, pin string) (int64, error) {
	return s.requestPayout(ctx, uid, func(aff *Affiliate) error { return s.checkPIN(ctx, aff, pin) }, true)
}

// RequestPayoutChecked is RequestPayout with the account 提现 PIN
// (-15q, one PIN per account): check verifies it (payouts.CheckPin,
// with its own lockout) instead of the old referral PIN, which is no
// longer read. Everything else is RequestPayout unchanged.
func (s *Service) RequestPayoutChecked(ctx context.Context, uid string, check func() error) (int64, error) {
	if check == nil {
		return 0, &Error{Msg: "Set a payout PIN first."}
	}
	return s.requestPayout(ctx, uid, func(*Affiliate) error { return check() }, false)
}

func (s *Service) requestPayout(ctx context.Context, uid string, check func(*Affiliate) error, referralPIN bool) (int64, error) {
	aff, err := s.ForUser(ctx, uid)
	if err != nil {
		return 0, err
	}
	if aff.Status != "active" {
		return 0, &Error{Msg: "This affiliate account is suspended."}
	}
	if aff.PayoutLocked == 0 {
		return 0, &Error{Msg: "Lock your payout wallet before requesting a payout."}
	}
	if err := check(aff); err != nil {
		return 0, err
	}
	minimum, err := s.settingInt(ctx, "min_payout_cents")
	if err != nil {
		return 0, err
	}
	now := s.a.Now()
	var rid int64
	err = s.tx(ctx, true, func(conn *sql.Conn) error {
		current, e := affiliateByUser(ctx, conn, uid)
		if e != nil {
			return e
		}
		if current == nil || current.Status != "active" || current.PayoutLocked != 1 || !sameNullableText(current.PayoutMethod, aff.PayoutMethod) || !sameNullableText(current.PayoutAddress, aff.PayoutAddress) || (referralPIN && (current.PINHash == nil || aff.PINHash == nil || *current.PINHash != *aff.PINHash)) {
			return &Error{Msg: "Payout settings changed; reload before requesting."}
		}
		rows, err := conn.QueryContext(ctx,
			"SELECT "+commissionCols+" FROM affiliate_commissions WHERE affiliate_user=? AND status='approved' AND eligible_at<=? AND payout_request_id IS NULL ORDER BY created,id LIMIT 10001", uid, now)
		if err != nil {
			return err
		}
		eligible, err := scanCommissions(rows)
		if err != nil {
			return err
		}
		if len(eligible) > 10000 {
			return &Error{Msg: "Payout requires reconciliation."}
		}
		var amount int64
		for _, r := range eligible {
			ok, e := s.commissionSourceValid(ctx, conn, r)
			if e != nil {
				return e
			}
			if !ok {
				return &Error{Msg: "Commission payment source requires reconciliation."}
			}
			if r.Currency != eligible[0].Currency {
				return &Error{Msg: "Mixed currencies require separate payout requests."}
			}
			if r.Amount <= 0 || amount > math.MaxInt64-r.Amount {
				return &Error{Msg: "Invalid payout amount."}
			}
			amount += r.Amount
		}
		if len(eligible) == 0 {
			var openID int64
			err := conn.QueryRowContext(ctx,
				"SELECT id FROM affiliate_payout_requests WHERE affiliate_user=? AND status IN ('pending','processing','uncertain') ORDER BY created,id LIMIT 1", uid).Scan(&openID)
			if err == nil {
				rid = openID
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if amount < minimum || len(eligible) == 0 {
			return &Error{Msg: "Eligible approved commissions are below the minimum payout."}
		}
		res, err := conn.ExecContext(ctx,
			"INSERT INTO affiliate_payout_requests(affiliate_user,amount,currency,method,address,status,created) VALUES(?,?,?,?,?,'pending',?)",
			uid, amount, eligible[0].Currency, aff.PayoutMethod, aff.PayoutAddress, now)
		if err != nil {
			return err
		}
		rid, err = res.LastInsertId()
		if err != nil {
			return err
		}
		for _, r := range eligible {
			if _, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET status='paid',payout_request_id=? WHERE id=?", rid, r.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return rid, err
}

// PayoutRequests lists the user's payout requests, newest first.
func (s *Service) PayoutRequests(ctx context.Context, uid string) ([]*PayoutRequest, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT "+payoutRequestCols+" FROM affiliate_payout_requests WHERE affiliate_user=? ORDER BY created DESC LIMIT 50", uid)
	if err != nil {
		return nil, err
	}
	return scanPayoutRequests(rows)
}

// ---------- admin ----------

// AdminAffiliates lists every affiliate with account email and
// derived figures, in enrollment order.
func (s *Service) AdminAffiliates(ctx context.Context) ([]*AdminAffiliate, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT f."+strings.ReplaceAll(affiliateCols, ",", ",f.")+",ac.email,"+
			"(SELECT COUNT(*) FROM affiliate_refs r WHERE r.affiliate_user=f.user_id) signups,"+
			"(SELECT COALESCE(SUM(amount),0) FROM affiliate_commissions m WHERE m.affiliate_user=f.user_id AND m.status!='reversed') earned "+
			"FROM affiliates f JOIN accounts ac ON ac.id=f.user_id ORDER BY f.created")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminAffiliate
	for rows.Next() {
		aa := &AdminAffiliate{}
		// Scan through a view that shares the affiliate prefix.
		holder := &adminAffiliateScanner{aa: aa}
		if err := rows.Scan(holder.dests()...); err != nil {
			return nil, err
		}
		holder.finish()
		out = append(out, aa)
	}
	return out, rows.Err()
}

// adminAffiliateScanner adapts scanAffiliate to the joined admin row.
type adminAffiliateScanner struct {
	aa     *AdminAffiliate
	bp     sql.NullInt64
	method sql.NullString
	addr   sql.NullString
	pin    sql.NullString
}

func (h *adminAffiliateScanner) dests() []any {
	a := &h.aa.Affiliate
	return []any{&a.UserID, &a.ReferralCode, &h.bp, &a.Status, &h.method, &h.addr,
		&a.PayoutLocked, &a.PayoutLockedAt, &h.pin, &a.PINFails, &a.PINLockedUntil, &a.Created,
		&h.aa.Email, &h.aa.Signups, &h.aa.Earned}
}

func (h *adminAffiliateScanner) finish() {
	a := &h.aa.Affiliate
	if h.bp.Valid {
		v := h.bp.Int64
		a.CommissionBP = &v
	}
	if h.method.Valid {
		v := h.method.String
		a.PayoutMethod = &v
	}
	if h.addr.Valid {
		v := h.addr.String
		a.PayoutAddress = &v
	}
	if h.pin.Valid {
		v := h.pin.String
		a.PINHash = &v
	}
}

// AdminCommissions lists commissions in one status, oldest first.
func (s *Service) AdminCommissions(ctx context.Context, status string, limit int64) ([]*AdminCommission, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT m."+strings.ReplaceAll(commissionCols, ",", ",m.")+",ac.email AS affiliate_email,rc.email AS referred_email "+
			"FROM affiliate_commissions m JOIN accounts ac ON ac.id=m.affiliate_user JOIN accounts rc ON rc.id=m.referred_user "+
			"WHERE m.status=? ORDER BY m.created LIMIT ?", status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminCommission
	for rows.Next() {
		ac := &AdminCommission{}
		m := &ac.Commission
		var approvedAt, paidAt, prID sql.NullInt64
		var note sql.NullString
		err := rows.Scan(&m.ID, &m.AffiliateUser, &m.ReferredUser, &m.OrderID, &m.OrderAmount,
			&m.Currency, &m.PctBP, &m.Amount, &m.Status, &m.EligibleAt, &m.Created,
			&approvedAt, &paidAt, &prID, &note, &ac.AffiliateEmail, &ac.ReferredEmail)
		if err != nil {
			return nil, err
		}
		if approvedAt.Valid {
			v := approvedAt.Int64
			m.ApprovedAt = &v
		}
		if paidAt.Valid {
			v := paidAt.Int64
			m.PaidAt = &v
		}
		if prID.Valid {
			v := prID.Int64
			m.PayoutRequestID = &v
		}
		if note.Valid {
			v := note.String
			m.Note = &v
		}
		out = append(out, ac)
	}
	return out, rows.Err()
}

// AdminPayoutRequests lists payout requests in one status, oldest
// first.
func (s *Service) AdminPayoutRequests(ctx context.Context, status string) ([]*AdminPayoutRequest, error) {
	rows, err := s.a.DB().QueryContext(ctx,
		"SELECT p."+strings.ReplaceAll(payoutRequestCols, ",", ",p.")+",ac.email "+
			"FROM affiliate_payout_requests p JOIN accounts ac ON ac.id=p.affiliate_user WHERE p.status=? ORDER BY p.created", status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminPayoutRequest
	for rows.Next() {
		ap := &AdminPayoutRequest{}
		r := &ap.PayoutRequest
		var handledAt sql.NullInt64
		var handledBy, note sql.NullString
		err := rows.Scan(&r.ID, &r.AffiliateUser, &r.Amount, &r.Currency, &r.Method, &r.Address,
			&r.Status, &r.Created, &handledAt, &handledBy, &note, &ap.Email)
		if err != nil {
			return nil, err
		}
		if handledAt.Valid {
			v := handledAt.Int64
			r.HandledAt = &v
		}
		if handledBy.Valid {
			v := handledBy.String
			r.HandledBy = &v
		}
		if note.Valid {
			v := note.String
			r.Note = &v
		}
		out = append(out, ap)
	}
	return out, rows.Err()
}

// SetRate sets a per-user commission rate in basis points.
func (s *Service) SetRate(ctx context.Context, targetUID string, bp int64) error {
	if bp < 0 || bp > 10000 {
		return &Error{Msg: "Rate out of range."}
	}
	if _, err := s.ForUser(ctx, targetUID); err != nil {
		return err
	}
	_, err := s.a.DB().ExecContext(ctx, "UPDATE affiliates SET commission_bp=? WHERE user_id=?", bp, targetUID)
	return err
}

// SetStatus suspends or reactivates an affiliate.
func (s *Service) SetStatus(ctx context.Context, targetUID, status string) error {
	if status != "active" && status != "suspended" {
		return &Error{Msg: "Invalid status."}
	}
	if _, err := s.ForUser(ctx, targetUID); err != nil {
		return err
	}
	_, err := s.a.DB().ExecContext(ctx, "UPDATE affiliates SET status=? WHERE user_id=?", status, targetUID)
	return err
}

// ReviewCommission approves a pending commission or rejects a pending
// or approved one that is not inside a payout.
func (s *Service) ReviewCommission(ctx context.Context, id int64, action, note string) error {
	return s.tx(ctx, true, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE id=?", id)
		m, err := scanCommission(row)
		if errors.Is(err, sql.ErrNoRows) {
			return &Error{Msg: "Unknown commission."}
		}
		if err != nil {
			return err
		}
		if action == "approve" && m.Status == "pending" {
			ok, e := s.commissionSourceValid(ctx, conn, m)
			if e != nil {
				return e
			}
			if !ok {
				return &Error{Msg: "Commission payment source requires reconciliation."}
			}
			_, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET status='approved',approved_at=? WHERE id=?", s.a.Now(), m.ID)
			return err
		}
		if action == "reject" && (m.Status == "pending" || m.Status == "approved") && m.PayoutRequestID == nil {
			reason := note
			if reason == "" {
				reason = "Rejected by admin"
			}
			_, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET status='reversed',note=? WHERE id=?", reason, m.ID)
			return err
		}
		return &Error{Msg: "Commission cannot be changed in its current state."}
	})
}

// BulkApprove approves every pending commission and returns the
// number of rows changed.
func (s *Service) BulkApprove(ctx context.Context) (int64, error) {
	var changed int64
	err := s.tx(ctx, true, func(c *sql.Conn) error {
		rows, e := c.QueryContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE status='pending' ORDER BY id LIMIT 10000")
		if e != nil {
			return e
		}
		list, e := scanCommissions(rows)
		if e != nil {
			return e
		}
		for _, m := range list {
			ok, e := s.commissionSourceValid(ctx, c, m)
			if e != nil {
				return e
			}
			if !ok {
				continue
			}
			r, e := c.ExecContext(ctx, `UPDATE affiliate_commissions SET status='approved',approved_at=? WHERE id=? AND status='pending'`, s.a.Now(), m.ID)
			if e != nil {
				return e
			}
			n, e := r.RowsAffected()
			if e != nil {
				return e
			}
			changed += n
		}
		return nil
	})
	return changed, err
}
