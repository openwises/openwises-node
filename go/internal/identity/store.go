// store.go is a behavior-equivalent Go port of
// platform/app/openwises_identity/desktop_store.py (394 lines).
//
// Injected SQLite grant store. Routes must verify DPoP before calling
// this store (see Store.ReserveProof / enrollment composition). No global
// credentials, filesystem paths, transport or alliance membership. The
// operator must initialize the store before enabling the reviewed
// feature.
//
// Port notes: Python's db is a context-manager factory whose connections
// commit on clean exit and roll back on error, with sqlite3's implicit
// transaction opened lazily before DML and explicit BEGIN IMMEDIATE for
// critical sections. Conn reproduces exactly that: a dedicated *sql.Conn
// per operation, lazy deferred BEGIN before the first DML statement,
// explicit BeginImmediate, Commit on success / Rollback on error in
// WithConn. Only digests of codes, tokens and proof JTIs are ever stored.
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// GrantSchema is desktop_store.SCHEMA, unchanged. Table names carry the
// desktop_ prefix and are rewritten per profile by Store.SQL.
const GrantSchema = `
CREATE TABLE IF NOT EXISTS desktop_site_policy (
 issuer TEXT NOT NULL, site_id TEXT NOT NULL, allowed INTEGER NOT NULL DEFAULT 0 CHECK(allowed IN(0,1)),
 updated_at INTEGER NOT NULL, PRIMARY KEY(issuer,site_id)
);
CREATE TABLE IF NOT EXISTS desktop_consents (digest TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS desktop_devices (
 id TEXT PRIMARY KEY, issuer TEXT NOT NULL, site_id TEXT NOT NULL,
 client_id TEXT NOT NULL, user_id INTEGER NOT NULL, subject TEXT NOT NULL,
 jkt TEXT NOT NULL, stamp TEXT NOT NULL, scopes TEXT NOT NULL,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 activated_at INTEGER, revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS desktop_codes (
 digest TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES desktop_devices(id) ON DELETE CASCADE,
 challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE IF NOT EXISTS desktop_tokens (
 digest TEXT PRIMARY KEY, kind TEXT NOT NULL, device_id TEXT NOT NULL REFERENCES desktop_devices(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE INDEX IF NOT EXISTS desktop_tokens_device ON desktop_tokens(device_id);
CREATE TABLE IF NOT EXISTS desktop_proofs (
 issuer TEXT NOT NULL, site_id TEXT NOT NULL, jkt TEXT NOT NULL,
 digest TEXT NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(issuer,site_id,jkt,digest)
);
CREATE TABLE IF NOT EXISTS desktop_rate_limits (
 bucket TEXT PRIMARY KEY, "window" INTEGER NOT NULL, count INTEGER NOT NULL
);
`

// Account is the account view the store's injected loader returns
// (Python desktop_store.Account). ExpiresAt is nil for Python's None.
type Account struct {
	Subject           string
	Status            string
	ExpiresAt         *int64
	PasswordStamp     string
	AIEntitled        bool
	WorkspaceEntitled bool
	PlanName          string
}

// Expired ports Account.expired: an account is expired when its status is
// "expired" or its (truthy) expiry has passed.
func (a *Account) Expired(now int64) bool {
	return a.Status == "expired" ||
		(a.ExpiresAt != nil && *a.ExpiresAt != 0 && *a.ExpiresAt <= now)
}

// AvailableIdentity ports Account.available_identity.
func (a *Account) AvailableIdentity() bool {
	return a.Status == "active" || a.Status == "expired"
}

// Authorized is a successfully authorized device grant
// (Python desktop_store.Authorized). UserID keeps the stored type: int64
// for the desktop profile, string for the instance profile.
type Authorized struct {
	DeviceID string
	Subject  string
	UserID   any
	Scopes   []string
	Account  *Account
}

// IssueResult is the dict returned by Store.Issue: the one-time code, the
// new device ID and the echoed authorization state.
type IssueResult struct {
	Code     string
	DeviceID string
	State    string
}

// TokenResult is the token response dict built by Store.tokens.
type TokenResult struct {
	Site         string
	SiteID       string
	Subject      string
	TokenType    string
	AccessToken  string
	RefreshToken string
	// ExpiresAt is the access-token expiry in MILLISECONDS, as in Python.
	ExpiresAt int64
	Scope     []string
}

// StatusResult is the dict returned by Store.StatusAuthorized.
type StatusResult struct {
	Site    string
	SiteID  string
	Subject string
	Account struct {
		Status    string
		ExpiresAt *int64 // milliseconds; nil for Python's None
	}
	Plan struct {
		Name    string
		Expired bool
	}
	// Balance is always nil, as in Python.
	Balance      any
	Entitlements struct {
		AIChat          bool
		RemoteWorkspace bool
	}
}

// SiteSettings is the dict returned by Store.SiteSettings.
type SiteSettings struct {
	Allowed   bool
	UpdatedAt *int64
}

// DeviceInfo is one row of a device listing (scopes already decoded,
// status already derived).
type DeviceInfo struct {
	ID          string
	UserID      any
	Scopes      []string
	CreatedAt   int64
	ExpiresAt   int64
	ActivatedAt *int64
	RevokedAt   *int64
	Status      string
}

// DeviceCursor is a device-list pagination cursor: (created_at, id).
type DeviceCursor struct {
	CreatedAt int64
	ID        string
}

// DeviceList is the dict returned by the device listings.
type DeviceList struct {
	Devices []DeviceInfo
	Next    *DeviceCursor
}

// PageRequest carries the optional listing parameters (Python's
// before=None / limit=50 defaults).
type PageRequest struct {
	Before *DeviceCursor
	Limit  *int64 // nil means 50
}

// Row is one result row with name-based column access, mirroring
// sqlite3.Row as the Python store uses it.
type Row struct {
	vals map[string]any
}

// Null reports whether the column is SQL NULL (or absent).
func (r *Row) Null(col string) bool {
	v, ok := r.vals[col]
	return !ok || v == nil
}

// Str returns the column as a string ("" for NULL).
func (r *Row) Str(col string) string {
	s, _ := r.vals[col].(string)
	return s
}

// Int returns the column as an integer (0 for NULL).
func (r *Row) Int(col string) int64 {
	n, _ := r.vals[col].(int64)
	return n
}

// Any returns the raw column value (nil for NULL).
func (r *Row) Any(col string) any { return r.vals[col] }

// Conn is a dedicated database connection reproducing the Python
// sqlite3 connection contract the store is written against: an implicit
// (deferred) transaction opens lazily before the first DML statement,
// BEGIN IMMEDIATE is explicit, and the owner (Store.WithConn or the
// caller) settles the transaction.
type Conn struct {
	db     *sql.DB
	ownsDB bool // a per-operation handle is closed with the operation
	conn   *sql.Conn
	tx     int // 0 = none, 1 = deferred (implicit), 2 = immediate (explicit)
}

// InTransaction reports whether a transaction is open
// (Python connection.in_transaction).
func (c *Conn) InTransaction() bool { return c.tx != 0 }

// BeginImmediate opens an explicit BEGIN IMMEDIATE transaction. Like
// SQLite, it fails when a transaction is already open.
func (c *Conn) BeginImmediate() error {
	if c.tx != 0 {
		return errors.New("cannot start a transaction within a transaction")
	}
	if _, err := c.conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	c.tx = 2
	return nil
}

func (c *Conn) beginDeferred() error {
	if c.tx != 0 {
		return nil
	}
	if _, err := c.conn.ExecContext(context.Background(), "BEGIN"); err != nil {
		return err
	}
	c.tx = 1
	return nil
}

func isDML(query string) bool {
	fields := strings.Fields(query)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToUpper(fields[0]) {
	case "INSERT", "UPDATE", "DELETE", "REPLACE":
		return true
	}
	return false
}

// Exec runs a statement and returns the affected row count. A DML
// statement first opens the implicit transaction, as sqlite3 does.
func (c *Conn) Exec(query string, args ...any) (int64, error) {
	if isDML(query) {
		if err := c.beginDeferred(); err != nil {
			return 0, err
		}
	}
	res, err := c.conn.ExecContext(context.Background(), query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExecContext is the context-aware Exec; it satisfies the querier shape
// internal/licensing's storage adapters consume.
func (c *Conn) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if isDML(query) {
		if err := c.beginDeferred(); err != nil {
			return nil, err
		}
	}
	return c.conn.ExecContext(ctx, query, args...)
}

// QueryRowContext satisfies the row-querier shape internal/licensing's
// storage adapters consume (e.g. Authority.Load inside an enrollment
// transaction).
func (c *Conn) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return c.conn.QueryRowContext(ctx, query, args...)
}

func (c *Conn) query(query string, args ...any) ([]*Row, error) {
	rows, err := c.conn.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []*Row
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := &Row{vals: make(map[string]any, len(cols))}
		for i, col := range cols {
			row.vals[col] = vals[i]
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// QueryRow returns the first row, or (nil, nil) when there is none
// (Python fetchone()).
func (c *Conn) QueryRow(query string, args ...any) (*Row, error) {
	rows, err := c.query(query, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// Query returns all rows (Python fetchall()).
func (c *Conn) Query(query string, args ...any) ([]*Row, error) {
	return c.query(query, args...)
}

// ExecuteScript mirrors sqlite3's executescript: any open transaction is
// committed first, then the script's statements run directly. Only the
// static package schemas are ever passed here; they contain no semicolons
// inside literals, so splitting on ";" is exact for them.
func (c *Conn) ExecuteScript(script string) error {
	if c.tx != 0 {
		if _, err := c.conn.ExecContext(context.Background(), "COMMIT"); err != nil {
			return err
		}
		c.tx = 0
	}
	for _, stmt := range strings.Split(script, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := c.conn.ExecContext(context.Background(), stmt); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) settle(err error) error {
	defer func() {
		_ = c.conn.Close()
		if c.ownsDB {
			_ = c.db.Close()
		}
	}()
	if c.tx == 0 {
		return err
	}
	c.tx = 0
	if err != nil {
		_, _ = c.conn.ExecContext(context.Background(), "ROLLBACK")
		return err
	}
	if _, cerr := c.conn.ExecContext(context.Background(), "COMMIT"); cerr != nil {
		return cerr
	}
	return nil
}

// AuditFunc records an audit event inside the caller's transaction
// (Python's audit(c, kind, device_id, user_id) callback).
type AuditFunc func(c *Conn, event, deviceID string, userID any) error

// LoadAccountFunc loads the account for a stored owner ID inside the
// caller's transaction (Python's load_account(c, user_id)); a nil account
// means "no such account".
type LoadAccountFunc func(c *Conn, userID any) (*Account, error)

// Store is the injected grant store (Python desktop_store.Store).
type Store struct {
	// DB yields a fresh database handle per operation, like Python's db
	// context-manager factory.
	DB          func() (*sql.DB, error)
	Now         func() int64
	LoadAccount LoadAccountFunc
	Audit       AuditFunc
	// ManagementAudit defaults to Audit when not configured separately.
	ManagementAudit    AuditFunc
	RateKey            []byte
	Origin             string
	SiteID             string
	RequireSiteConsent bool
	// RotationAuthority (#26 F1) resolves a device's instance binding
	// inside the writer transaction; wired by the instance service.
	RotationAuthority RotationAuthorityFunc

	profile *ProtocolProfile
	shared  *sharedHandle // long-lived handle (StoreConfig.SharedHandle)
}

// Profile returns the store's canonical protocol profile.
func (s *Store) Profile() *ProtocolProfile { return s.profile }

// StoreConfig carries Store's injected dependencies (Python's keyword
// arguments). Profile nil means the desktop profile; RequireSiteConsent
// nil means true, both as in Python.
type StoreConfig struct {
	DB                 func() (*sql.DB, error)
	Now                func() int64
	LoadAccount        LoadAccountFunc
	Audit              AuditFunc
	ManagementAudit    AuditFunc
	Origin             string
	SiteID             string
	RateKey            []byte
	RequireSiteConsent *bool
	Profile            *ProtocolProfile
	// SharedHandle keeps one long-lived handle (obtained from DB once)
	// for every operation instead of a fresh handle per operation.
	// Each operation still runs on its own dedicated connection with
	// its own transaction; the handle is bound to the database DB first
	// returned and, for a file database, re-opened through DB when that
	// file is replaced, exactly as a fresh handle would see it.
	SharedHandle bool
}

// NewStore validates the profile, the site identity and the rate context,
// in Python's order.
func NewStore(cfg StoreConfig) (*Store, error) {
	profile := cfg.Profile
	if profile == nil {
		profile = DesktopProfile
	}
	profile, err := CheckedProfile(profile)
	if err != nil {
		return nil, err
	}
	origin, siteID, err := Identity(cfg.Origin, cfg.SiteID)
	if err != nil {
		return nil, err
	}
	if len(cfg.RateKey) < 32 {
		return nil, errors.New("Invalid rate context")
	}
	managementAudit := cfg.ManagementAudit
	if managementAudit == nil {
		managementAudit = cfg.Audit
	}
	requireConsent := true
	if cfg.RequireSiteConsent != nil {
		requireConsent = *cfg.RequireSiteConsent
	}
	st := &Store{
		DB: cfg.DB, Now: cfg.Now, LoadAccount: cfg.LoadAccount,
		Audit: cfg.Audit, ManagementAudit: managementAudit,
		RateKey: cfg.RateKey, Origin: origin, SiteID: siteID,
		RequireSiteConsent: requireConsent, profile: profile,
	}
	if cfg.SharedHandle {
		st.shared = &sharedHandle{}
	}
	return st, nil
}

// SQL ports Store.sql: only authored store SQL passes here, never
// parameters or callback SQL. Reviewed profiles have fixed identifiers,
// so the desktop_ table prefix (and, for opaque owner IDs, the user_id
// column type) is rewritten textually, exactly as in Python.
func (s *Store) SQL(statement string) string {
	statement = strings.ReplaceAll(statement, "desktop_", s.profile.TablePrefix)
	if s.profile.OpaqueOwnerIDs {
		statement = strings.ReplaceAll(statement, "user_id INTEGER", "user_id TEXT")
	}
	return statement
}

// OpenConn opens one operation's connection. The caller must settle it
// via WithConn or Conn's lifecycle; Store methods all go through WithConn.
func (s *Store) OpenConn() (*Conn, error) {
	if s.shared != nil {
		db, err := s.shared.get(s.DB)
		if err != nil {
			return nil, err
		}
		sc, err := db.Conn(context.Background())
		if err != nil {
			return nil, err
		}
		return &Conn{db: db, conn: sc}, nil
	}
	db, err := s.DB()
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	sc, err := db.Conn(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Conn{db: db, ownsDB: true, conn: sc}, nil
}

// WithConn runs fn inside Python's `with self.db() as c:` contract:
// commit on clean return, rollback on error.
func (s *Store) WithConn(fn func(c *Conn) error) error {
	c, err := s.OpenConn()
	if err != nil {
		return err
	}
	return c.settle(fn(c))
}

// Initialize creates the grant schema and the (disabled) site policy row.
// Explicit operator/test action, never called at package import.
func (s *Store) Initialize() error {
	return s.WithConn(func(c *Conn) error {
		if err := c.ExecuteScript(s.SQL(GrantSchema)); err != nil {
			return err
		}
		_, err := c.Exec(s.SQL("INSERT INTO desktop_site_policy VALUES(?,?,0,?) ON CONFLICT(issuer,site_id) DO NOTHING"),
			s.Origin, s.SiteID, s.Now())
		return err
	})
}

// Digest ports Store._digest: the SHA-256 hex digest of a code, token or
// proof ID. Values outside 16..256 code points, or not ASCII, are an
// invalid grant.
func (s *Store) Digest(value string) (string, error) {
	if n := utf8.RuneCountInString(value); n < 16 || n > 256 || !isASCII(value) {
		return "", errInvalidGrant()
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:]), nil
}

func constTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func tokenURLSafe() string {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	return B64(raw[:])
}

// Limit ports Store.limit: a fixed-window rate limiter whose bucket is
// an HMAC of (origin, site, kind, peer), so raw peers are never stored.
// A separate committed transaction counts unsuccessful attempts too.
func (s *Store) Limit(kind, peer string) error {
	if kind != "authorize" && kind != "token" && kind != "resource" {
		return errors.New("Invalid limiter")
	}
	now := s.Now()
	peerRunes := []rune(peer)
	if len(peerRunes) > 200 {
		peer = string(peerRunes[:200])
	}
	framed := pyCompactArray(s.Origin, s.SiteID, kind, peer)
	mac := hmac.New(sha256.New, s.RateKey)
	mac.Write([]byte(framed))
	bucket := hex.EncodeToString(mac.Sum(nil))
	maximum := int64(20)
	if kind == "resource" {
		maximum = 120
	}
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if _, err := c.Exec(s.SQL(`DELETE FROM desktop_rate_limits WHERE "window"<?`), now-3600); err != nil {
			return err
		}
		row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_rate_limits WHERE bucket=?"), bucket)
		if err != nil {
			return err
		}
		if row != nil && now-row.Int("window") < 60 {
			if row.Int("count") >= maximum {
				return pairingError("slow_down", 429)
			}
			_, err = c.Exec(s.SQL("UPDATE desktop_rate_limits SET count=count+1 WHERE bucket=?"), bucket)
			return err
		}
		_, err = c.Exec(s.SQL(`INSERT INTO desktop_rate_limits VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET "window"=excluded."window", count=1`),
			bucket, now)
		return err
	})
}

// ReserveProof ports Store._proof: atomically reserve a verified proof's
// JTI before grant/token processing. A failed exchange cannot reuse a
// proof; a replayed JTI is an invalid proof.
func (s *Store) ReserveProof(proof *Proof) error {
	_, err := s.ReserveProofAt(proof)
	return err
}

// ReserveProofAt is ReserveProof that also returns the reservation time
// t_res (#26 F1 R2.1), the Store.Now() read for the reservation.
func (s *Store) ReserveProofAt(proof *Proof) (int64, error) {
	if proof == nil {
		return 0, pairingError("invalid_dpop_proof", 400)
	}
	now := s.Now()
	return now, s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if _, err := c.Exec(s.SQL("DELETE FROM desktop_proofs WHERE expires_at<?"), now); err != nil {
			return err
		}
		digest, err := s.Digest(proof.JTI)
		if err != nil {
			return err
		}
		found, err := c.QueryRow(s.SQL("SELECT 1 FROM desktop_proofs WHERE issuer=? AND site_id=? AND jkt=? AND digest=?"),
			s.Origin, s.SiteID, proof.Thumbprint, digest)
		if err != nil {
			return err
		}
		if found != nil {
			return pairingError("invalid_dpop_proof", 400)
		}
		_, err = c.Exec(s.SQL("INSERT INTO desktop_proofs VALUES(?,?,?,?,?)"),
			s.Origin, s.SiteID, proof.Thumbprint, digest, now+120)
		return err
	})
}

func (s *Store) device(c *Conn, deviceID string) (*Row, error) {
	return c.QueryRow(s.SQL("SELECT * FROM desktop_devices WHERE id=? AND issuer=? AND site_id=? AND client_id=?"),
		deviceID, s.Origin, s.SiteID, s.profile.ClientID)
}

// live resolves the device's account inside the caller's transaction.
// A binding mismatch is a soft invalid_grant; a revoked/expired device or
// an account that no longer matches the device (subject, password stamp,
// availability) revokes the device durably and is a soft device_revoked.
// Soft errors are returned, not raised, so the caller commits the
// revocation before surfacing them — exactly Python's (account, error)
// tuple from _live.
func (s *Store) live(c *Conn, device *Row, proof *Proof, now int64) (*Account, *PairingError, error) {
	if device == nil || !constTimeEqual(device.Str("jkt"), proof.Thumbprint) {
		return nil, errInvalidGrant(), nil
	}
	if !device.Null("revoked_at") || device.Int("expires_at") <= now {
		return nil, errDeviceRevoked(), nil
	}
	account, err := s.LoadAccount(c, device.Any("user_id"))
	if err != nil {
		return nil, nil, err
	}
	if account == nil || !account.AvailableIdentity() ||
		account.Subject != device.Str("subject") ||
		!constTimeEqual(account.PasswordStamp, device.Str("stamp")) {
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=?"), now, device.Str("id")); err != nil {
			return nil, nil, err
		}
		if err := s.Audit(c, "identity_revoked", device.Str("id"), device.Any("user_id")); err != nil {
			return nil, nil, err
		}
		return nil, errDeviceRevoked(), nil
	}
	return account, nil, nil
}

// Issue ports Store.issue: only authenticated explicit browser consent
// may call this.
func (s *Store) Issue(userID any, parameters map[string]any, consentID any) (*IssueResult, error) {
	var result *IssueResult
	err := s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		var err error
		result, err = s.IssueInTransaction(c, userID, parameters, consentID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// IssueInTransaction ports Store._issue_in_transaction: shared atomic
// issuance for a purpose-specific binding transaction. The caller owns
// the transaction, which must already be open.
func (s *Store) IssueInTransaction(c *Conn, userID any, parameters map[string]any, consentID any) (*IssueResult, error) {
	if !c.InTransaction() {
		return nil, errors.New("Issuance transaction required")
	}
	if s.profile.OpaqueOwnerIDs {
		uid, ok := userID.(string)
		if !ok || uid == "" || utf8.RuneCountInString(uid) > 200 {
			return nil, pairingError("account_inactive", 403)
		}
	}
	params, err := AuthorizationParameters(parameters, s.profile)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	code, deviceID := tokenURLSafe(), NewUUIDString()
	if err := s.RequireSiteAllowed(c); err != nil {
		return nil, err
	}
	account, err := s.LoadAccount(c, userID)
	if err != nil {
		return nil, err
	}
	if account == nil || !account.AvailableIdentity() {
		return nil, pairingError("account_inactive", 403)
	}
	if err := s.consumeConsent(c, userID, consentID, now); err != nil {
		return nil, err
	}
	scopesJSON := pyJSONValue(params.Scopes, false)
	if _, err := c.Exec(s.SQL("INSERT INTO desktop_devices VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)"),
		deviceID, s.Origin, s.SiteID, s.profile.ClientID, userID, account.Subject,
		params.DPoPJKT, account.PasswordStamp, scopesJSON, now, now+RefreshTTL); err != nil {
		return nil, err
	}
	codeDigest, err := s.Digest(code)
	if err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("INSERT INTO desktop_codes VALUES(?,?,?,?,?,NULL)"),
		codeDigest, deviceID, params.Challenge, s.profile.Callback, now+CodeTTL); err != nil {
		return nil, err
	}
	if err := s.Audit(c, "consent", deviceID, userID); err != nil {
		return nil, err
	}
	return &IssueResult{Code: code, DeviceID: deviceID, State: params.State}, nil
}

func (s *Store) consumeConsent(c *Conn, userID any, consentID any, now int64) error {
	framed := pyCompactArray(s.Origin, s.SiteID, userID, consentID)
	sum := sha256.Sum256([]byte(framed))
	digest := hex.EncodeToString(sum[:])
	consent, ok := consentID.(string)
	if !ok {
		return errInvalidRequest()
	}
	if n := utf8.RuneCountInString(consent); n < 22 || n > 128 {
		return errInvalidRequest()
	}
	if _, err := c.Exec(s.SQL("DELETE FROM desktop_consents WHERE expires_at<?"), now); err != nil {
		return err
	}
	found, err := c.QueryRow(s.SQL("SELECT 1 FROM desktop_consents WHERE digest=?"), digest)
	if err != nil {
		return err
	}
	if found != nil {
		return pairingError("consent_used", 400)
	}
	_, err = c.Exec(s.SQL("INSERT INTO desktop_consents VALUES(?,?)"), digest, now+3600)
	return err
}

// Cancel ports Store.cancel: consume a consent ID as denied, so it can
// never later be submitted as an approval.
func (s *Store) Cancel(userID any, consentID any) error {
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if err := s.consumeConsent(c, userID, consentID, s.Now()); err != nil {
			return err
		}
		return s.Audit(c, "consent_denied", "", userID)
	})
}

func (s *Store) tokens(c *Conn, device *Row, now int64) (*TokenResult, error) {
	access := s.profile.TokenPrefix + "at_" + tokenURLSafe()
	refresh := s.profile.TokenPrefix + "rt_" + tokenURLSafe()
	accessExpiry := now + AccessTTL
	if deviceExpiry := device.Int("expires_at"); deviceExpiry < accessExpiry {
		accessExpiry = deviceExpiry
	}
	accessDigest, err := s.Digest(access)
	if err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("INSERT INTO desktop_tokens VALUES(?,?,?,?,NULL)"),
		accessDigest, "access", device.Str("id"), accessExpiry); err != nil {
		return nil, err
	}
	refreshDigest, err := s.Digest(refresh)
	if err != nil {
		return nil, err
	}
	if _, err := c.Exec(s.SQL("INSERT INTO desktop_tokens VALUES(?,?,?,?,NULL)"),
		refreshDigest, "refresh", device.Str("id"), device.Int("expires_at")); err != nil {
		return nil, err
	}
	scopes, err := parseScopes(device.Str("scopes"))
	if err != nil {
		return nil, err
	}
	return &TokenResult{
		Site: s.Origin, SiteID: s.SiteID, Subject: device.Str("subject"),
		TokenType: "DPoP", AccessToken: access, RefreshToken: refresh,
		ExpiresAt: accessExpiry * 1000, Scope: scopes,
	}, nil
}

func parseScopes(text string) ([]string, error) {
	var scopes []string
	if err := json.Unmarshal([]byte(text), &scopes); err != nil {
		return nil, err
	}
	return scopes, nil
}

// Exchange ports Store.exchange: redeem an authorization code for a
// DPoP-bound token pair. The proof is reserved before processing, and a
// replayed code revokes the whole device family.
func (s *Store) Exchange(code, verifier, clientID, redirectURI string, proof *Proof) (*TokenResult, error) {
	if redirectURI != "" && renamedClient(s.profile, clientID, redirectURI) {
		clientID, redirectURI = s.profile.ClientID, s.profile.Callback
	}
	if clientID != s.profile.ClientID || redirectURI != s.profile.Callback {
		return nil, errInvalidGrant()
	}
	if err := s.ReserveProof(proof); err != nil {
		return nil, err
	}
	now := s.Now()
	var result *TokenResult
	var soft *PairingError
	err := s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if err := s.RequireSiteAllowed(c); err != nil {
			return err
		}
		codeDigest, err := s.Digest(code)
		if err != nil {
			return err
		}
		row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_codes WHERE digest=?"), codeDigest)
		if err != nil {
			return err
		}
		var device *Row
		if row != nil {
			if device, err = s.device(c, row.Str("device_id")); err != nil {
				return err
			}
		}
		if row == nil || device == nil || row.Int("expires_at") <= now {
			return errInvalidGrant()
		}
		if err := VerifyChallenge(verifier, row.Str("challenge")); err != nil {
			return err
		}
		_, softErr, hardErr := s.live(c, device, proof, now)
		if hardErr != nil {
			return hardErr
		}
		if softErr != nil {
			soft = softErr
			return nil
		}
		if !row.Null("used_at") {
			if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=?"), now, device.Str("id")); err != nil {
				return err
			}
			if err := s.Audit(c, "replay_revoked", device.Str("id"), device.Any("user_id")); err != nil {
				return err
			}
			soft = errInvalidGrant()
			return nil
		}
		if _, err := c.Exec(s.SQL("UPDATE desktop_codes SET used_at=? WHERE digest=? AND used_at IS NULL"),
			now, row.Str("digest")); err != nil {
			return err
		}
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET activated_at=? WHERE id=?"), now, device.Str("id")); err != nil {
			return err
		}
		tokens, err := s.tokens(c, device, now)
		if err != nil {
			return err
		}
		result = tokens
		return s.Audit(c, "connected", device.Str("id"), device.Any("user_id"))
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, soft
	}
	return result, nil
}

// Refresh ports Store.refresh: rotate a refresh token. Any soft failure
// from the in-transaction core (including device revocation) surfaces as
// invalid_grant, as in Python.
func (s *Store) Refresh(refreshToken, clientID string, proof *Proof) (*TokenResult, error) {
	if renamedClient(s.profile, clientID, "") {
		clientID = s.profile.ClientID
	}
	if clientID != s.profile.ClientID {
		return nil, errInvalidGrant()
	}
	if err := s.ReserveProof(proof); err != nil {
		return nil, err
	}
	var result *TokenResult
	var soft *PairingError
	err := s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		var hardErr error
		result, soft, hardErr = s.RefreshInTransaction(c, refreshToken, clientID, proof, nil)
		return hardErr
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, errInvalidGrant()
	}
	return result, nil
}

// RefreshInTransaction ports Store._refresh_in_transaction: trusted
// composition; the proof must be reserved before this transaction and
// the caller owns the (already open) transaction. renewUntil, when set,
// is a bounded instance-only device-lifetime renewal. Soft failures are
// returned as the second value so the caller commits their side effects
// (replay revocation) before converting them.
func (s *Store) RefreshInTransaction(c *Conn, refreshToken, clientID string, proof *Proof, renewUntil *int64) (*TokenResult, *PairingError, error) {
	if !c.InTransaction() {
		return nil, nil, errors.New("Refresh transaction required")
	}
	if renamedClient(s.profile, clientID, "") {
		clientID = s.profile.ClientID
	}
	if clientID != s.profile.ClientID {
		return nil, nil, errInvalidGrant()
	}
	now := s.Now()
	if renewUntil != nil && (s.profile != InstanceProfile ||
		!(*renewUntil > now && *renewUntil <= now+RefreshTTL)) {
		return nil, nil, errors.New("Bounded instance-only renewal required")
	}
	if err := s.RequireSiteAllowed(c); err != nil {
		return nil, nil, err
	}
	tokenDigest, err := s.Digest(refreshToken)
	if err != nil {
		return nil, nil, err
	}
	row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_tokens WHERE digest=? AND kind='refresh'"), tokenDigest)
	if err != nil {
		return nil, nil, err
	}
	var device *Row
	if row != nil {
		if device, err = s.device(c, row.Str("device_id")); err != nil {
			return nil, nil, err
		}
	}
	if row == nil || device == nil {
		return nil, nil, errInvalidGrant()
	}
	_, soft, hard := s.live(c, device, proof, now)
	if hard != nil {
		return nil, nil, hard
	}
	if soft != nil {
		if soft.Code == "device_revoked" {
			if err := s.closeDeviceOps(c, device.Str("id"), "revoked", now); err != nil {
				return nil, nil, err
			}
		}
		return nil, soft, nil
	}
	if !row.Null("used_at") || row.Int("expires_at") <= now {
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=?"), now, device.Str("id")); err != nil {
			return nil, nil, err
		}
		if err := s.Audit(c, "replay_revoked", device.Str("id"), device.Any("user_id")); err != nil {
			return nil, nil, err
		}
		if err := s.closeDeviceOps(c, device.Str("id"), "revoked", now); err != nil {
			return nil, nil, err
		}
		return nil, errInvalidGrant(), nil
	}
	// #26 F1: a rotation generation refresh confirms (or is refused) here,
	// after every request gate passed and before the business action.
	if refusal, err := s.rotationUse(c, "refresh", tokenDigest, device, now); err != nil || refusal != nil {
		return nil, refusal, err
	}
	if renewUntil != nil {
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET expires_at=? WHERE id=?"), *renewUntil, device.Str("id")); err != nil {
			return nil, nil, err
		}
		device.vals["expires_at"] = *renewUntil
	}
	if _, err := c.Exec(s.SQL("UPDATE desktop_tokens SET used_at=? WHERE digest=? AND used_at IS NULL"),
		now, row.Str("digest")); err != nil {
		return nil, nil, err
	}
	result, err := s.tokens(c, device, now)
	if err != nil {
		return nil, nil, err
	}
	if err := s.Audit(c, "rotated", device.Str("id"), device.Any("user_id")); err != nil {
		return nil, nil, err
	}
	return result, nil, nil
}

// Authorize ports Store.authorize: validate an access token for a
// verified proof, optionally requiring one scope.
func (s *Store) Authorize(accessToken string, proof *Proof, scope string, allowExpiredRevoke bool) (*Authorized, error) {
	if err := s.ReserveProof(proof); err != nil {
		return nil, err
	}
	var result *Authorized
	var soft *PairingError
	err := s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		var hardErr error
		result, soft, hardErr = s.AuthorizeInTransaction(c, accessToken, proof, scope, allowExpiredRevoke)
		return hardErr
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, soft
	}
	return result, nil
}

// AuthorizeInTransaction ports Store._authorize_in_transaction: the
// caller reserves a verified proof before entering this transaction and
// owns it. Soft failures (device binding/revocation) are returned as the
// second value so the caller commits their side effects first.
func (s *Store) AuthorizeInTransaction(c *Conn, accessToken string, proof *Proof, scope string, allowExpiredRevoke bool) (*Authorized, *PairingError, error) {
	if !c.InTransaction() {
		return nil, nil, errors.New("Authorization transaction required")
	}
	now := s.Now()
	if err := s.RequireSiteAllowed(c); err != nil {
		return nil, nil, err
	}
	digest, derr := s.Digest(accessToken)
	if derr != nil {
		return nil, nil, errInvalidToken()
	}
	row, err := c.QueryRow(s.SQL("SELECT * FROM desktop_tokens WHERE digest=? AND kind='access'"), digest)
	if err != nil {
		return nil, nil, err
	}
	var device *Row
	if row != nil {
		if device, err = s.device(c, row.Str("device_id")); err != nil {
			return nil, nil, err
		}
	}
	if row == nil || device == nil {
		return nil, nil, errInvalidToken()
	}
	account, soft, hard := s.live(c, device, proof, now)
	if hard != nil {
		return nil, nil, hard
	}
	if soft != nil {
		if soft.Code == "device_revoked" {
			if err := s.closeDeviceOps(c, device.Str("id"), "revoked", now); err != nil {
				return nil, nil, err
			}
		}
		return nil, soft, nil
	}
	if row.Int("expires_at") <= now && !allowExpiredRevoke {
		return nil, nil, errInvalidToken()
	}
	scopes, err := parseScopes(device.Str("scopes"))
	if err != nil {
		return nil, nil, err
	}
	if scope != "" {
		found := false
		for _, item := range scopes {
			if item == scope {
				found = true
			}
		}
		if !found {
			return nil, nil, pairingError("insufficient_scope", 403)
		}
		if (scope == "ai:chat" || scope == "workspace:remote") && account.Expired(now) {
			return nil, nil, pairingError("plan_expired", 403)
		}
		if scope == "ai:chat" && !account.AIEntitled {
			return nil, nil, pairingError("insufficient_entitlement", 403)
		}
		if scope == "workspace:remote" && !account.WorkspaceEntitled {
			return nil, nil, pairingError("ssh_not_allowed", 403)
		}
	}
	// #26 F1: a rotation generation access confirms (or is refused) only
	// after full authorization (row, kind, expiry, jkt, live, scope).
	if !allowExpiredRevoke {
		if refusal, err := s.rotationUse(c, "access", digest, device, now); err != nil || refusal != nil {
			return nil, refusal, err
		}
	}
	return &Authorized{
		DeviceID: device.Str("id"), Subject: device.Str("subject"),
		UserID: device.Any("user_id"), Scopes: scopes, Account: account,
	}, nil, nil
}

// Status ports Store.status: authorize with the "profile" scope and
// render the status document.
func (s *Store) Status(accessToken string, proof *Proof) (*StatusResult, error) {
	authorized, err := s.Authorize(accessToken, proof, "profile", false)
	if err != nil {
		return nil, err
	}
	return s.StatusAuthorized(authorized), nil
}

// StatusAuthorized ports Store.status_authorized.
func (s *Store) StatusAuthorized(value *Authorized) *StatusResult {
	account := value.Account
	now := s.Now()
	var result StatusResult
	result.Site, result.SiteID, result.Subject = s.Origin, s.SiteID, value.Subject
	result.Account.Status = account.Status
	if account.ExpiresAt != nil && *account.ExpiresAt != 0 {
		ms := *account.ExpiresAt * 1000
		result.Account.ExpiresAt = &ms
	}
	result.Plan.Name = account.PlanName
	result.Plan.Expired = account.Expired(now)
	result.Balance = nil
	hasScope := func(want string) bool {
		for _, item := range value.Scopes {
			if item == want {
				return true
			}
		}
		return false
	}
	result.Entitlements.AIChat = hasScope("ai:chat") && account.AIEntitled && !account.Expired(now)
	result.Entitlements.RemoteWorkspace = hasScope("workspace:remote") && account.WorkspaceEntitled && !account.Expired(now)
	return &result
}

// Revoke ports Store.revoke: revoke the device behind an access token.
// An expired access token may still revoke (and only revoke).
func (s *Store) Revoke(accessToken string, proof *Proof) error {
	value, err := s.Authorize(accessToken, proof, "", true)
	if err != nil {
		return err
	}
	return s.WithConn(func(c *Conn) error {
		if _, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=? AND issuer=? AND site_id=?"),
			s.Now(), value.DeviceID, s.Origin, s.SiteID); err != nil {
			return err
		}
		row, err := s.device(c, value.DeviceID)
		if err != nil {
			return err
		}
		var userID any
		if row != nil {
			userID = row.Any("user_id")
		}
		return s.Audit(c, "device_revoked", value.DeviceID, userID)
	})
}

// RevokeOwner ports Store.revoke_owner: an owner's revocation of one of
// their own devices.
func (s *Store) RevokeOwner(deviceID string, userID any) error {
	return s.WithConn(func(c *Conn) error {
		count, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=? AND user_id=? AND issuer=? AND site_id=? AND client_id=? AND revoked_at IS NULL"),
			s.Now(), deviceID, userID, s.Origin, s.SiteID, s.profile.ClientID)
		if err != nil {
			return err
		}
		if count > 0 {
			return s.Audit(c, "owner_revoked", deviceID, userID)
		}
		return nil
	})
}

// RequireSiteAllowed ports Store._require_site_allowed: when site
// consent is required, the operator must have explicitly allowed this
// issuer/site pair.
func (s *Store) RequireSiteAllowed(c *Conn) error {
	if !s.RequireSiteConsent {
		return nil
	}
	row, err := c.QueryRow(s.SQL("SELECT allowed FROM desktop_site_policy WHERE issuer=? AND site_id=?"),
		s.Origin, s.SiteID)
	if err != nil {
		return err
	}
	if row == nil || row.Int("allowed") == 0 {
		return pairingError("not_found", 404)
	}
	return nil
}

// SiteSettings ports Store.site_settings.
func (s *Store) SiteSettings() (*SiteSettings, error) {
	var result *SiteSettings
	err := s.WithConn(func(c *Conn) error {
		row, err := c.QueryRow(s.SQL("SELECT allowed,updated_at FROM desktop_site_policy WHERE issuer=? AND site_id=?"),
			s.Origin, s.SiteID)
		if err != nil {
			return err
		}
		result = &SiteSettings{}
		if row != nil {
			result.Allowed = row.Int("allowed") != 0
			updated := row.Int("updated_at")
			result.UpdatedAt = &updated
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// SetSiteAllowed ports Store.set_site_allowed: flip the site policy.
// Disallowing revokes every live device of this profile on the site; the
// management audit fires only when something actually changed.
func (s *Store) SetSiteAllowed(allowed any, actor any) error {
	value, ok := allowed.(bool)
	if !ok {
		return errors.New("Boolean policy required")
	}
	return s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		previous, err := c.QueryRow(s.SQL("SELECT allowed FROM desktop_site_policy WHERE issuer=? AND site_id=?"),
			s.Origin, s.SiteID)
		if err != nil {
			return err
		}
		allowedInt := int64(0)
		if value {
			allowedInt = 1
		}
		if _, err := c.Exec(s.SQL("INSERT INTO desktop_site_policy VALUES(?,?,?,?) ON CONFLICT(issuer,site_id) DO UPDATE SET allowed=excluded.allowed,updated_at=excluded.updated_at"),
			s.Origin, s.SiteID, allowedInt, s.Now()); err != nil {
			return err
		}
		var revoked int64
		if !value {
			revoked, err = c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE issuer=? AND site_id=? AND client_id=? AND revoked_at IS NULL"),
				s.Now(), s.Origin, s.SiteID, s.profile.ClientID)
			if err != nil {
				return err
			}
		}
		if previous == nil || (previous.Int("allowed") != 0) != value || revoked > 0 {
			event := "site_disabled"
			if value {
				event = "site_enabled"
			}
			return s.ManagementAudit(c, event, s.SiteID, actor)
		}
		return nil
	})
}

func (s *Store) listDevices(userID any, filterUser bool, page PageRequest) (*DeviceList, error) {
	limit := int64(50)
	if page.Limit != nil {
		limit = *page.Limit
	}
	if limit < 1 || limit > 100 {
		return nil, errors.New("Invalid page size")
	}
	if page.Before != nil && utf8.RuneCountInString(page.Before.ID) > 64 {
		return nil, errors.New("Invalid cursor")
	}
	args := []any{s.Origin, s.SiteID, s.profile.ClientID}
	where := "issuer=? AND site_id=? AND client_id=?"
	if filterUser {
		where += " AND user_id=?"
		args = append(args, userID)
	}
	if page.Before != nil {
		where += " AND (created_at<? OR (created_at=? AND id<?))"
		args = append(args, page.Before.CreatedAt, page.Before.CreatedAt, page.Before.ID)
	}
	args = append(args, limit+1)
	var rows []*Row
	err := s.WithConn(func(c *Conn) error {
		var err error
		rows, err = c.Query(s.SQL("SELECT id,user_id,scopes,created_at,expires_at,activated_at,revoked_at FROM desktop_devices WHERE "+where+" ORDER BY created_at DESC,id DESC LIMIT ?"), args...)
		return err
	})
	if err != nil {
		return nil, err
	}
	now := s.Now()
	result := &DeviceList{}
	count := len(rows)
	if count > int(limit) {
		count = int(limit)
	}
	for _, row := range rows[:count] {
		scopes, err := parseScopes(row.Str("scopes"))
		if err != nil {
			return nil, err
		}
		item := DeviceInfo{
			ID: row.Str("id"), UserID: row.Any("user_id"), Scopes: scopes,
			CreatedAt: row.Int("created_at"), ExpiresAt: row.Int("expires_at"),
		}
		if !row.Null("activated_at") {
			v := row.Int("activated_at")
			item.ActivatedAt = &v
		}
		if !row.Null("revoked_at") {
			v := row.Int("revoked_at")
			item.RevokedAt = &v
		}
		switch {
		case item.RevokedAt != nil:
			item.Status = "revoked"
		case item.ExpiresAt <= now:
			item.Status = "expired"
		case item.ActivatedAt != nil:
			item.Status = "connected"
		default:
			item.Status = "pending"
		}
		result.Devices = append(result.Devices, item)
	}
	if len(rows) > int(limit) && len(result.Devices) > 0 {
		last := result.Devices[len(result.Devices)-1]
		result.Next = &DeviceCursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	return result, nil
}

// DevicesForOwner ports Store.devices_for_owner.
func (s *Store) DevicesForOwner(userID any, page PageRequest) (*DeviceList, error) {
	if s.profile.OpaqueOwnerIDs {
		uid, ok := userID.(string)
		if !ok || uid == "" || utf8.RuneCountInString(uid) > 200 {
			return nil, errors.New("Invalid owner")
		}
	} else {
		switch v := userID.(type) {
		case int64:
			if v < 1 {
				return nil, errors.New("Invalid owner")
			}
		case int:
			if v < 1 {
				return nil, errors.New("Invalid owner")
			}
		default:
			return nil, errors.New("Invalid owner")
		}
	}
	return s.listDevices(userID, true, page)
}

// DevicesForAdmin ports Store.devices_for_admin. The framework adapter
// MUST authenticate the administrator before calling.
func (s *Store) DevicesForAdmin(page PageRequest) (*DeviceList, error) {
	return s.listDevices(nil, false, page)
}

// RevokeAdmin ports Store.revoke_admin.
func (s *Store) RevokeAdmin(deviceID string, actor any) (bool, error) {
	revoked := false
	err := s.WithConn(func(c *Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		count, err := c.Exec(s.SQL("UPDATE desktop_devices SET revoked_at=? WHERE id=? AND issuer=? AND site_id=? AND client_id=? AND revoked_at IS NULL"),
			s.Now(), deviceID, s.Origin, s.SiteID, s.profile.ClientID)
		if err != nil {
			return err
		}
		if count > 0 {
			revoked = true
			return s.ManagementAudit(c, "admin_revoked", deviceID, actor)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return revoked, nil
}

// sharedHandle is a store's long-lived database handle. It is opened
// once through the store's own DB factory, so it can only ever reach the
// database that factory names; for a file database the file identity
// is re-checked before every operation and a replaced or removed file
// re-opens the handle through the factory (what a fresh per-operation
// handle would have reached).
type sharedHandle struct {
	mu   sync.Mutex
	db   *sql.DB
	path string      // main database file ("" for non-file databases)
	file os.FileInfo // identity of path when the handle was opened
}

func (h *sharedHandle) get(open func() (*sql.DB, error)) (*sql.DB, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.db != nil && h.path != "" {
		info, err := os.Stat(h.path)
		if err != nil || !os.SameFile(info, h.file) {
			_ = h.db.Close()
			h.db = nil
		}
	}
	if h.db != nil {
		return h.db, nil
	}
	if open == nil {
		return nil, errors.New("store database factory required")
	}
	db, err := open()
	if err != nil {
		return nil, err
	}
	// Per-operation connections: idle ones are kept for reuse; the open
	// count stays unbounded like the per-operation handles were.
	db.SetMaxIdleConns(2)
	path, err := mainFile(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	h.path, h.file = "", nil
	if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		h.path, h.file = path, info
	}
	h.db = db
	return db, nil
}

// mainFile is the main database's file path from PRAGMA database_list,
// "" for in-memory or non-file (PostgreSQL compatibility) databases.
func mainFile(db *sql.DB) (string, error) {
	rows, err := db.Query(`PRAGMA database_list`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name string
		var file sql.NullString
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return "", err
		}
		if name == "main" {
			if !file.Valid || file.String == "" || strings.HasPrefix(file.String, "postgres:") {
				return "", nil
			}
			return file.String, nil
		}
	}
	return "", rows.Err()
}
