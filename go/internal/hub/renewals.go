package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// OrderLicenses ports order_licenses.OrderLicenses: the idempotent
// order-to-license projection from the payment owner's verified
// outbox. Internal only; the caller supplies the transaction.

type ProjectionConflict struct{ Msg string }

func (e *ProjectionConflict) Error() string { return e.Msg }

func conflict(msg string) *ProjectionConflict { return &ProjectionConflict{Msg: msg} }

var orderLicenseFields = []string{"owner_id", "order_id", "product_ref", "receipt_provider", "receipt_id",
	"amount", "currency", "period_end", "days", "max_instances", "created", "context_hash"}

var (
	accountRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	hex64Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	providers  = map[string]bool{"stripe": true, "nowpayments": true}
	currencies = map[string]bool{"usd": true, "eur": true, "gbp": true}
)

// OrderContextHash ports payment_protocol.order_context_hash.
func OrderContextHash(provider, providerAccount, environment, offerRevision string) (string, error) {
	if !providers[provider] || (environment != "test" && environment != "live") {
		return "", errors.New("Invalid payment context")
	}
	if !accountRe.MatchString(providerAccount) {
		return "", errors.New("Merchant connection profile required")
	}
	if !hex64Re.MatchString(offerRevision) {
		return "", errors.New("Invalid frozen offer revision")
	}
	sum := sha256.Sum256([]byte(canonicalJSON(map[string]any{
		"provider": provider, "provider_account": providerAccount,
		"environment": environment, "offer_revision": offerRevision,
	})))
	return hex.EncodeToString(sum[:]), nil
}

// LicenseRow is one central_order_licenses row.
type LicenseRow struct {
	OrderID        string
	LicenseID      string
	OwnerID        string
	ProductRef     string
	MaxInstances   int64
	EntitlementEnd int64
	Revision       int64
	ContextHash    string
}

type OrderLicenses struct {
	A Accounts
}

func NewOrderLicenses(accounts Accounts) *OrderLicenses { return &OrderLicenses{A: accounts} }

// Initialize creates the projection tables (explicit candidate
// initialization only, as in Python).
func (o *OrderLicenses) Initialize() error {
	db := o.A.DB()
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS central_order_licenses(
 order_id TEXT PRIMARY KEY,license_id TEXT UNIQUE NOT NULL,owner_id TEXT NOT NULL,
 product_ref TEXT NOT NULL,max_instances INTEGER NOT NULL,
 entitlement_end INTEGER NOT NULL,revision INTEGER NOT NULL,context_hash TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS central_license_facts(
 fact_id TEXT PRIMARY KEY,receipt_provider TEXT NOT NULL,receipt_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL,order_id TEXT NOT NULL,license_id TEXT NOT NULL,
 applied_at INTEGER NOT NULL,UNIQUE(receipt_provider,receipt_id))`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func strField(row map[string]any, key string) string {
	if s, ok := row[key].(string); ok {
		return s
	}
	return ""
}

// ValidateCheckoutContext ports OrderLicenses.validate_checkout_context
// (a pure preflight; call BEFORE any external checkout request).
func (o *OrderLicenses) ValidateCheckoutContext(order map[string]any) (string, error) {
	if order == nil {
		return "", conflict("Frozen order context required")
	}
	expected, err := OrderContextHash(strField(order, "provider"), strField(order, "provider_account"),
		strField(order, "environment"), strField(order, "offer_revision"))
	if err != nil {
		return "", conflict("Frozen merchant context invalid")
	}
	if strField(order, "context_hash") != expected {
		return "", conflict("Payment context does not match frozen merchant terms")
	}
	return expected, nil
}

func queryMap(tx *sql.Tx, query string, args ...any) (map[string]any, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	return scanMap(rows)
}

func queryMaps(tx *sql.Tx, query string, args ...any) ([]map[string]any, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		m, err := scanMap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func scanMap(rows *sql.Rows) (map[string]any, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for i, col := range cols {
		out[col] = vals[i]
	}
	return out, nil
}

func licenseFromMap(row map[string]any) *LicenseRow {
	if row == nil {
		return nil
	}
	l := &LicenseRow{
		OrderID: strField(row, "order_id"), LicenseID: strField(row, "license_id"),
		OwnerID: strField(row, "owner_id"), ProductRef: strField(row, "product_ref"),
		ContextHash: strField(row, "context_hash"),
	}
	if v, ok := row["max_instances"].(int64); ok {
		l.MaxInstances = v
	}
	if v, ok := row["entitlement_end"].(int64); ok {
		l.EntitlementEnd = v
	}
	if v, ok := row["revision"].(int64); ok {
		l.Revision = v
	}
	return l
}

func (o *OrderLicenses) license(tx *sql.Tx, orderID string) (*LicenseRow, error) {
	row, err := queryMap(tx, `SELECT * FROM central_order_licenses WHERE order_id=?`, orderID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, conflict("Missing delivered license")
	}
	return licenseFromMap(row), nil
}

// pythonTruthy mirrors Python truthiness for values read back from SQLite
// (order_licenses.py buyer gate: `not buyer["verified"] or buyer["disabled"]`).
// A missing flag (SQL NULL) is falsy, so a missing verified flag fails closed
// exactly as in Python; an int64(0)-only comparison would let NULL through.
func pythonTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	case string:
		return len(t) > 0
	case []byte:
		return len(t) > 0
	default:
		return true
	}
}

// ProjectVerifiedPayment ports OrderLicenses.project_verified_payment.
// COMMIT stays with the caller, exactly as in Python.
func (o *OrderLicenses) ProjectVerifiedPayment(tx *sql.Tx, factID string) (string, *LicenseRow, error) {
	if tx == nil {
		return "", nil, errors.New("Caller-owned transaction required")
	}
	fact, err := queryMap(tx, `SELECT * FROM central_payment_facts WHERE id=?`, factID)
	if err != nil {
		return "", nil, err
	}
	if fact == nil {
		return "", nil, conflict("Verified fact missing")
	}
	if !hex64Re.MatchString(strField(fact, "context_hash")) {
		return "", nil, conflict("Frozen payment context required")
	}
	order, err := queryMap(tx, `SELECT * FROM central_payment_orders WHERE id=?`, fact["order_id"])
	if err != nil {
		return "", nil, err
	}
	if order == nil {
		order = map[string]any{}
	}
	expected, err := o.ValidateCheckoutContext(order)
	if err != nil {
		return "", nil, err
	}
	if expected != strField(fact, "context_hash") {
		return "", nil, conflict("Payment context does not match verified fact")
	}
	fpValues := map[string]any{}
	for _, k := range orderLicenseFields {
		fpValues[k] = fact[k]
	}
	fpSum := sha256.Sum256([]byte(canonicalJSON(fpValues)))
	fingerprint := hex.EncodeToString(fpSum[:])
	applied, err := queryMaps(tx, `SELECT * FROM central_license_facts WHERE fact_id=?
            OR (receipt_provider=? AND receipt_id=?)`,
		factID, fact["receipt_provider"], fact["receipt_id"])
	if err != nil {
		return "", nil, err
	}
	if len(applied) > 0 {
		for _, r := range applied {
			if strField(r, "fingerprint") != fingerprint || strField(r, "order_id") != strField(fact, "order_id") {
				return "", nil, conflict("Fact ID or receipt content conflict")
			}
		}
		lic, err := o.license(tx, strField(fact, "order_id"))
		if err != nil {
			return "", nil, err
		}
		return "duplicate", lic, nil
	}
	receipt, err := queryMap(tx, `SELECT * FROM central_payment_receipts
            WHERE provider=? AND receipt_id=?`,
		fact["receipt_provider"], fact["receipt_id"])
	if err != nil {
		return "", nil, err
	}
	mismatch := receipt == nil || len(order) == 0 ||
		strField(order, "context_hash") != strField(fact, "context_hash") ||
		strField(receipt, "context_hash") != strField(fact, "context_hash") ||
		(strField(order, "environment") != "test" && strField(order, "environment") != "live") ||
		!hex64Re.MatchString(strField(order, "offer_revision")) ||
		strField(order, "state") != "verified" || strField(receipt, "state") != "verified" ||
		strField(receipt, "order_id") != strField(fact, "order_id") ||
		strField(order, "provider") != strField(fact, "receipt_provider")
	if !mismatch {
		for _, k := range []string{"owner_id", "product_ref", "amount", "currency", "days", "max_instances"} {
			if order[k] != fact[k] {
				mismatch = true
			}
		}
		for _, k := range []string{"amount", "currency", "period_end"} {
			if receipt[k] != fact[k] {
				mismatch = true
			}
		}
	}
	if mismatch {
		return "", nil, conflict("Verified immutable order/receipt mismatch")
	}
	buyer, err := queryMap(tx, `SELECT verified,disabled,role FROM accounts WHERE id=?`, fact["owner_id"])
	if err != nil {
		return "", nil, err
	}
	if buyer == nil || !pythonTruthy(buyer["verified"]) || pythonTruthy(buyer["disabled"]) || strField(buyer, "role") == "admin" {
		return "", nil, errors.New("Existing active verified customer required")
	}
	intField := func(k string) (int64, bool) {
		v, ok := fact[k].(int64)
		return v, ok
	}
	amount, okA := intField("amount")
	days, okD := intField("days")
	maxInst, okM := intField("max_instances")
	created, okC := intField("created")
	periodEnd, okP := intField("period_end")
	if !providers[strField(fact, "receipt_provider")] || !currencies[strField(fact, "currency")] ||
		!okA || !okD || !okM || !okC || !okP ||
		amount <= 0 || amount > 10000000 || days < 1 || days > 3650 ||
		maxInst < 1 || maxInst > 100 || created < 0 || created > o.A.Now() {
		return "", nil, conflict("Invalid frozen payment terms")
	}
	current, err := queryMap(tx, `SELECT * FROM central_order_licenses WHERE order_id=?`, fact["order_id"])
	if err != nil {
		return "", nil, err
	}
	if current != nil {
		for _, k := range []string{"owner_id", "product_ref", "max_instances", "context_hash"} {
			if current[k] != fact[k] {
				return "", nil, conflict("License reassignment denied")
			}
		}
	}
	var end int64
	switch strField(order, "kind") {
	case "subscription":
		if !(created < periodEnd && periodEnd <= created+400*86400) {
			return "", nil, conflict("Verified invoice period required")
		}
		end = periodEnd
		if current != nil {
			if v, ok := current["entitlement_end"].(int64); ok && v > end {
				end = v
			}
		}
	case "once":
		if periodEnd != 0 {
			return "", nil, conflict("One-time purchase cannot set invoice expiry")
		}
		if current != nil {
			return "", nil, conflict("One-time order already delivered")
		}
		end = created + days*86400
	default:
		return "", nil, conflict("Unsupported order kind")
	}
	licenseID := ""
	var revision int64 = 1
	if current != nil {
		licenseID = strField(current, "license_id")
		curRev, _ := current["revision"].(int64)
		curEnd, _ := current["entitlement_end"].(int64)
		revision = curRev
		if end != curEnd {
			revision++
		}
	} else {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return "", nil, err
		}
		licenseID = base64.RawURLEncoding.EncodeToString(raw)
	}
	if _, err := tx.Exec(`INSERT INTO central_order_licenses VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(order_id) DO UPDATE SET entitlement_end=excluded.entitlement_end,
            revision=excluded.revision`,
		fact["order_id"], licenseID, fact["owner_id"], fact["product_ref"],
		fact["max_instances"], end, revision, fact["context_hash"]); err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(`INSERT INTO central_license_facts VALUES(?,?,?,?,?,?,?)`,
		factID, fact["receipt_provider"], fact["receipt_id"], fingerprint,
		fact["order_id"], licenseID, o.A.Now()); err != nil {
		return "", nil, err
	}
	lic, err := o.license(tx, strField(fact, "order_id"))
	if err != nil {
		return "", nil, err
	}
	return "accepted", lic, nil
}

// ForOwner ports OrderLicenses.for_owner.
func (o *OrderLicenses) ForOwner(ownerID string) ([]*LicenseRow, error) {
	rows, err := o.A.DB().Query(`SELECT * FROM central_order_licenses WHERE owner_id=? ORDER BY order_id`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LicenseRow
	for rows.Next() {
		m, err := scanMap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, licenseFromMap(m))
	}
	return out, rows.Err()
}

// PaidEntitlementSync ports instance_lifecycle.PaidEntitlementSync.
// Tier licenses (licensing.TierProductRef) have no payment evidence and
// are renewed by portal.Accounts.SyncTierLicense, so they are skipped.
// The Store handle is construction wiring Python gets from the shared
// connection; the authority and accounts must be the same database
// (the liveentry composition guarantees it).
type PaidEntitlementSync struct {
	A         Accounts
	Authority *licensing.Authority
	Store     *identity.Store
	Enabled   bool
}

// Tick ports PaidEntitlementSync.tick.
func (s *PaidEntitlementSync) Tick(limit int) (int, error) {
	if !s.Enabled {
		return 0, nil
	}
	if limit < 1 || limit > 100 {
		return 0, errors.New("Bounded batch required")
	}
	changed := 0
	orders := NewOrderLicenses(s.A)
	err := s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		rows, err := c.Query(`SELECT b.instance_id FROM license_authority_bindings b
                JOIN central_order_licenses l ON l.order_id=b.order_id AND l.owner_id=b.owner_id
                AND l.license_id=b.license_id WHERE b.status='active' AND l.entitlement_end>b.entitlement_end
                AND l.product_ref<>? ORDER BY b.instance_id LIMIT ?`, licensing.TierProductRef, limit)
		if err != nil {
			return err
		}
		for _, row := range rows {
			snapshot, err := s.Authority.Load(c, row.Str("instance_id"))
			if err != nil {
				return err
			}
			if snapshot == nil || snapshot.Status != "active" {
				continue
			}
			b := snapshot.Binding
			term, err := c.QueryRow(`SELECT * FROM central_order_licenses WHERE order_id=? AND owner_id=? AND license_id=?`,
				b.OrderID, b.OwnerID, b.LicenseID)
			if err != nil {
				return err
			}
			orderRow, err := c.QueryRow(`SELECT * FROM central_payment_orders WHERE id=?`, b.OrderID)
			if err != nil {
				return err
			}
			if term == nil || orderRow == nil {
				return errors.New("Verified unchanged payment context required")
			}
			orderMap := map[string]any{
				"provider": orderRow.Any("provider"), "provider_account": orderRow.Any("provider_account"),
				"environment": orderRow.Any("environment"), "offer_revision": orderRow.Any("offer_revision"),
				"context_hash": orderRow.Any("context_hash"),
			}
			validated, verr := orders.ValidateCheckoutContext(orderMap)
			if verr != nil {
				return verr
			}
			if orderRow.Str("state") != "verified" || term.Str("context_hash") != validated {
				return errors.New("Verified unchanged payment context required")
			}
			evidence, err := c.QueryRow(`SELECT 1 AS one FROM central_license_facts a JOIN central_payment_facts f ON f.id=a.fact_id
                    WHERE a.order_id=? AND a.license_id=? AND f.owner_id=? AND f.context_hash=?`,
				b.OrderID, b.LicenseID, b.OwnerID, term.Str("context_hash"))
			if err != nil {
				return err
			}
			revisionValue, isInt := term.Any("revision").(int64)
			if evidence == nil || !isInt || revisionValue < 1 {
				return errors.New("Applied software payment evidence required")
			}
			revision := snapshot.Revision + 1
			if revisionValue > revision {
				revision = revisionValue
			}
			next := &licensing.AuthoritySnapshot{
				Binding: b, Revision: revision,
				EntitlementEnd: term.Int("entitlement_end"), Status: snapshot.Status,
			}
			expected := snapshot.Revision
			if err := s.Authority.InstallApprovedOn(c, next, &expected); err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}
