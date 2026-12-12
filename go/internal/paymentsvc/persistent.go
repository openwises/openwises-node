package paymentsvc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/licensing"
	"openwises/platform/internal/paymentprotocol"
)

// Accounts is the existing customer identity store. A service never owns or
// closes it and never copies its identities or private settings elsewhere.
type Accounts interface {
	DB() *sql.DB
	Now() int64
	CipherEncrypt([]byte) (string, error)
	CipherDecrypt(string) ([]byte, error)
	PlaneName() string
}

// Projection is the canonical license projector acknowledgement, not a new
// license or instance-authority implementation.
type Projection struct {
	Status, OrderID, LicenseID, OwnerID, ProductRef string
	MaxInstances, EntitlementEnd, Revision          int64
}

// TxProjector deliberately takes the caller's transaction. The payment fact,
// canonical license application and delivery ACK must commit together.
type TxProjector interface {
	Database() *sql.DB
	ValidateCheckoutContext(map[string]any) error
	ProjectInTx(*sql.Tx, string) (Projection, error)
	RevokeOrderInTx(*sql.Tx, string, string) (int64, error)
}

type Options struct {
	BaseURL string
	// Only NEW checkout is controlled by this master capability. Historical
	// callbacks, cancellation, reconciliation and records remain reachable.
	CollectionEnabled bool
	Transport         Transport
	HTTPTransport     http.RoundTripper
	Projector         TxProjector
	Accrual           Accrual
	// When referral accrual is configured, its terminal reversal/hold must
	// participate in the same customer transaction as the financial decision.
	OnTerminal func(*sql.Tx, string, string) error
	// Test entitlements require both this explicit isolated-test capability and
	// an injected synthetic API transport; an HTTP transport never qualifies.
	AllowTest bool
	// AuthorizeAdmin is supplied by the authenticated management composition.
	// Nil denies every management write. Customer identities cannot replace it.
	AuthorizeAdmin func(context.Context, string) error
}

type PersistentService struct {
	a            Accounts
	opts         Options
	adminContext context.Context
}

var (
	ErrStorage         = paymentError("Payment storage is unavailable")
	ErrCommitUncertain = paymentError("Payment storage outcome is uncertain; inspect the same order before retrying")
	idPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	productPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// The current A/C platform tier is granted by its existing subscription/tier
// writer. Generic software offers must never sell or overwrite it again.
const reservedTierProduct = licensing.TierProductRef

func IsReservedProduct(ref string) bool { return ref == reservedTierProduct }
func IsReservedOrder(id, owner, product string) bool {
	return IsReservedProduct(product) || id == licensing.TierOrderID(owner)
}

func New(accounts Accounts, opts Options) (*PersistentService, error) {
	if accounts == nil || accounts.DB() == nil || accounts.PlaneName() != "customer" {
		return nil, paymentError("Customer payment owner required")
	}
	u, e := url.Parse(opts.BaseURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, paymentError("Canonical payment origin required")
	}
	opts.BaseURL = strings.TrimSuffix(opts.BaseURL, "/")
	if opts.Projector == nil || opts.Projector.Database() != accounts.DB() {
		return nil, paymentError("License account adapter mismatch")
	}
	if opts.Accrual != nil && opts.OnTerminal == nil {
		return nil, paymentError("Payment accrual requires transactional reversal")
	}
	return &PersistentService{a: accounts, opts: opts}, nil
}

func (s *PersistentService) terminalAccounting(tx *sql.Tx, orderID, reason string) error {
	if s.opts.OnTerminal == nil {
		return nil
	}
	if e := s.opts.OnTerminal(tx, orderID, reason); e != nil {
		return paymentError("Payment accounting reversal could not be acknowledged")
	}
	return nil
}

func (s *PersistentService) Database() *sql.DB { return s.a.DB() }

// WithAdminContext scopes an invocation to a management-composition capability.
// The context itself grants nothing: the injected verifier must recognize its
// own private trusted-dispatch marker and the matching verified actor.
func (s *PersistentService) WithAdminContext(ctx context.Context) *PersistentService {
	c := *s
	c.adminContext = ctx
	return &c
}

// tx obtains the existing backend's writer lock before reading the realm or
// financial state. The no-op UPDATE is also understood by pgcompat; do not
// replace this with a pool-level precheck or an unlocked read-then-write.
func (s *PersistentService) tx(write bool, fn func(*sql.Tx) error) error {
	if s == nil || s.a == nil || s.a.PlaneName() != "customer" {
		return ErrUnavailable
	}
	tx, e := s.a.DB().BeginTx(context.Background(), nil)
	if e != nil {
		return ErrStorage
	}
	defer tx.Rollback()
	if write {
		if _, e = tx.Exec(`UPDATE identity_plane SET scope=scope WHERE id=1 AND scope='customer'`); e != nil {
			return ErrStorage
		}
	}
	var realm string
	if e = tx.QueryRow(`SELECT scope FROM identity_plane WHERE id=1`).Scan(&realm); e != nil || realm != "customer" {
		return paymentError("Customer payment owner required")
	}
	if e = fn(tx); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return ErrCommitUncertain
	}
	return nil
}

func (s *PersistentService) admin(actor string) error {
	if actor == "" || len(actor) > 200 || s.opts.AuthorizeAdmin == nil || s.adminContext == nil {
		return paymentError("Administrator authorization required")
	}
	if e := s.opts.AuthorizeAdmin(s.adminContext, actor); e != nil {
		return paymentError("Administrator authorization required")
	}
	return nil
}

func requireBuyer(tx *sql.Tx, uid string) error {
	if !idPattern.MatchString(uid) {
		return paymentError("A verified customer account is required")
	}
	var role string
	var verified, disabled int64
	if e := tx.QueryRow(`SELECT role,verified,disabled FROM accounts WHERE id=?`, uid).Scan(&role, &verified, &disabled); e != nil || role != "buyer" || verified != 1 || disabled != 0 {
		return paymentError("A verified customer account is required")
	}
	return nil
}

func newID(prefix string) (string, error) {
	var b [18]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrStorage
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
func flag(v string) (bool, error) {
	switch v {
	case "", "0", "false", "off":
		return false, nil
	case "1", "true", "on":
		return true, nil
	}
	return false, paymentError("Invalid payment setting")
}
func intInput(v string) (int64, error) {
	n, e := strconv.ParseInt(v, 10, 64)
	if e != nil {
		return 0, paymentError("Invalid offer amount or term")
	}
	return n, nil
}
func text(m map[string]any, k string) string { v, _ := m[k].(string); return v }
func integer(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case json.Number:
		n, e := x.Int64()
		return n, e == nil
	}
	return 0, false
}
func number(m map[string]any, k string) (int64, bool) { return integer(m[k]) }
func object(v any) map[string]any                     { x, _ := v.(map[string]any); return x }
func truth(v any) bool                                { x, _ := v.(bool); return x }
func hash(v any) (string, error) {
	// The frozen offer contract uses Python ensure_ascii=True, unlike the
	// NOWPayments signature serializer. Keep sorted compact JSON and integer
	// enabled exactly compatible for Chinese/emoji product names too.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if e := enc.Encode(v); e != nil {
		return "", e
	}
	var canonical strings.Builder
	for _, r := range strings.TrimSuffix(b.String(), "\n") {
		if r < 127 {
			canonical.WriteRune(r)
		} else if r <= 0xffff {
			fmt.Fprintf(&canonical, `\u%04x`, r)
		} else {
			r -= 0x10000
			fmt.Fprintf(&canonical, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&1023))
		}
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return hex.EncodeToString(sum[:]), nil
}
func safeError(e error) error {
	if e == nil {
		return nil
	}
	var pe *PaymentError
	if errors.As(e, &pe) {
		return pe
	}
	var se *paymentprotocol.SourceError
	if errors.As(e, &se) {
		// Source ValueError/Unicode/KeyError strings can embed an untrusted
		// provider value. Only the fixed PaymentError vocabulary is public.
		if se.Kind == "PaymentError" {
			return paymentError(se.Message)
		}
		return paymentError("Payment provider evidence is unavailable")
	}
	return ErrStorage
}

func row(tx *sql.Tx, q string, args ...any) (map[string]any, error) {
	r, e := tx.Query(q, args...)
	if e != nil {
		return nil, ErrStorage
	}
	defer r.Close()
	cols, e := r.Columns()
	if e != nil {
		return nil, ErrStorage
	}
	if !r.Next() {
		if r.Err() != nil {
			return nil, ErrStorage
		}
		return nil, nil
	}
	values := make([]any, len(cols))
	ptr := make([]any, len(cols))
	for i := range values {
		ptr[i] = &values[i]
	}
	if e = r.Scan(ptr...); e != nil {
		return nil, ErrStorage
	}
	out := map[string]any{}
	for i, k := range cols {
		out[k] = values[i]
	}
	return out, nil
}

func rows(tx *sql.Tx, q string, args ...any) ([]map[string]any, error) {
	r, e := tx.Query(q, args...)
	if e != nil {
		return nil, ErrStorage
	}
	defer r.Close()
	cols, e := r.Columns()
	if e != nil {
		return nil, ErrStorage
	}
	out := []map[string]any{}
	for r.Next() {
		values := make([]any, len(cols))
		ptr := make([]any, len(cols))
		for i := range values {
			ptr[i] = &values[i]
		}
		if e = r.Scan(ptr...); e != nil {
			return nil, ErrStorage
		}
		m := map[string]any{}
		for i, k := range cols {
			m[k] = values[i]
		}
		out = append(out, m)
	}
	if r.Err() != nil {
		return nil, ErrStorage
	}
	return out, nil
}

func (s *PersistentService) audit(tx *sql.Tx, actor, action, target string) error {
	id, e := newID("pa_")
	if e != nil {
		return e
	}
	_, e = tx.Exec(`INSERT INTO central_payment_audit(id,actor,action,target,created) VALUES(?,?,?,?,?)`, id, actor, action, target, s.a.Now())
	if e != nil {
		return ErrStorage
	}
	return nil
}

func (s *PersistentService) api(cfg ProviderConfig) paymentprotocol.API {
	return func(provider, method, path string, data map[string]any, key string) (map[string]any, error) {
		if s.opts.Transport != nil {
			return s.opts.Transport(provider, method, path, data, key)
		}
		rt := s.opts.HTTPTransport
		if rt != nil {
			rt = softwareStripeTransport{base: rt}
		}
		return paymentprotocol.APIRequest(provider, method, path, protocolConfig(cfg), data, key, rt)
	}
}

func protocolConfig(c ProviderConfig) paymentprotocol.Config {
	return paymentprotocol.NewConfig(map[string]any{"enabled": c.Enabled, "test": c.Test, "api_key": c.APIKey, "webhook_secret": c.WebhookSecret, "connected_account": c.ConnectedAccount, "stripe_mode": c.StripeMode, "merchant_profile": c.MerchantProfile})
}
func environment(c ProviderConfig) string {
	if c.Test {
		return "test"
	}
	return "live"
}
func (s *PersistentService) testAllowed(c ProviderConfig) bool {
	return !c.Test || s.opts.AllowTest && s.opts.Transport != nil
}

// Redact even accidental generic formatting/serialization of private settings.
func (c ProviderConfig) String() string {
	return fmt.Sprintf("paymentsvc.ProviderConfig(enabled=%t,test=%t,credentials=redacted)", c.Enabled, c.Test)
}
func (c ProviderConfig) GoString() string { return c.String() }
func (c ProviderConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(PublicStatus{Enabled: c.Enabled, Test: c.Test, APISet: c.APIKey != "", WebhookSet: c.WebhookSecret != "", ConnectedAccountSet: c.ConnectedAccount != "", StripeMode: c.StripeMode, ProfileSet: c.MerchantProfile != ""})
}
