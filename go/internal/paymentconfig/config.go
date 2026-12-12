package paymentconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"

	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/portal"
)

type Object = map[string]any

func failure(message string) error {
	return &paymentprotocol.SourceError{Kind: "PaymentError", Message: message}
}
func unavailable() error         { return failure("Canonical payment configuration is unavailable") }
func merchantUnavailable() error { return failure("Merchant configuration is unavailable") }

// Snapshot is private backend data. All formatting/JSON is redacted; obtaining
// an opaque protocol config does not establish merchant/customer authority.
type Snapshot struct {
	valid, enabled, test, collection    bool
	key, secret, account, profile, mode string
}

func (s Snapshot) Summary() Object {
	return Object{"enabled": s.enabled, "test": s.test, "operator_collection_enabled": s.collection, "api_set": s.key != "", "webhook_set": s.secret != "", "connected_account_set": s.account != "", "profile_set": s.profile != "", "stripe_mode": s.mode}
}
func (s Snapshot) String() string               { b, _ := json.Marshal(s.Summary()); return string(b) }
func (s Snapshot) GoString() string             { return s.String() }
func (s Snapshot) MarshalJSON() ([]byte, error) { return json.Marshal(s.Summary()) }
func (s Snapshot) ProtocolConfig() (paymentprotocol.Config, error) {
	if !s.valid {
		return paymentprotocol.Config{}, merchantUnavailable()
	}
	return paymentprotocol.NewConfig(s.private()), nil
}
func (s Snapshot) private() Object {
	return Object{"enabled": s.enabled, "test": s.test, "operator_collection_enabled": s.collection, "api_key": s.key, "webhook_secret": s.secret, "connected_account": s.account, "merchant_profile": s.profile, "stripe_mode": s.mode}
}
func defaultProvider() Object {
	return Object{"enabled": false, "test": true, "api_key": "", "webhook_secret": "", "connected_account": "", "stripe_mode": "direct", "merchant_profile": ""}
}
func providerConfig(settings Object, provider string) (Object, error) {
	if provider != "stripe" && provider != "nowpayments" {
		return nil, failure("Unsupported payment provider")
	}
	v, ok := settings[provider]
	if !ok {
		return defaultProvider(), nil
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, unavailable()
	}
	out := Object{}
	for k, v := range o {
		out[k] = v
	}
	return out, nil
}

var accountPattern = regexp.MustCompile(`^acct_[A-Za-z0-9]{1,100}$`)
var profilePattern = regexp.MustCompile(`^mp_[A-Za-z0-9_-]{1,100}$`)

// NormalizeProvider retains the canonical operator adapter's eight fields.
func NormalizeProvider(value any, requireCredentials bool) (Snapshot, error) {
	v, ok := value.(map[string]any)
	if !ok {
		return Snapshot{}, merchantUnavailable()
	}
	en, eok := v["enabled"].(bool)
	test, tok := v["test"].(bool)
	if !eok || !tok {
		return Snapshot{}, merchantUnavailable()
	}
	s := Snapshot{valid: true, enabled: en, test: test, collection: v["operator_collection_enabled"] == true, mode: "direct"}
	vals := map[string]*string{"api_key": &s.key, "webhook_secret": &s.secret, "connected_account": &s.account, "merchant_profile": &s.profile}
	for field, ptr := range vals {
		item := ""
		if x, exists := v[field]; exists {
			var yes bool
			item, yes = x.(string)
			if !yes {
				return Snapshot{}, merchantUnavailable()
			}
		}
		if len(item) > 512 || item != strings.TrimSpace(item) {
			return Snapshot{}, merchantUnavailable()
		}
		for _, c := range item {
			if c < 32 || c >= 127 {
				return Snapshot{}, merchantUnavailable()
			}
		}
		*ptr = item
	}
	if m, exists := v["stripe_mode"]; exists {
		var yes bool
		s.mode, yes = m.(string)
		if !yes {
			return Snapshot{}, merchantUnavailable()
		}
	}
	if s.mode != "direct" && s.mode != "connect" || s.mode == "direct" && s.account != "" || s.mode == "connect" && !accountPattern.MatchString(s.account) {
		return Snapshot{}, merchantUnavailable()
	}
	prefix := "sk_live_"
	if s.test {
		prefix = "sk_test_"
	}
	if s.key != "" && !strings.HasPrefix(s.key, prefix) || s.secret != "" && !strings.HasPrefix(s.secret, "whsec_") || s.profile != "" && !profilePattern.MatchString(s.profile) || s.key != "" && s.profile == "" || (requireCredentials || s.enabled) && (s.key == "" || s.secret == "" || s.profile == "") {
		return Snapshot{}, merchantUnavailable()
	}
	return s, nil
}
func readStrict(raw []byte) (Object, error) {
	value, err := paymentprotocol.ParseStrictObject(raw)
	if err != nil {
		return nil, unavailable()
	}
	return value, nil
}

type Options struct{ Enabled bool }
type Reader struct {
	owner   *portal.Accounts
	enabled bool
	root    string
}

func New(owner *portal.Accounts, options *Options) *Reader {
	r := &Reader{owner: owner}
	if options != nil {
		r.enabled = options.Enabled
	}
	if owner != nil {
		r.root = owner.Root
	}
	return r
}
func (r *Reader) gate() error {
	if r == nil || !r.enabled {
		return fmt.Errorf("payment configuration reader is disabled")
	}
	if r.owner == nil || r.owner.Root != r.root || r.owner.Plane != portal.PlaneCustomer {
		return unavailable()
	}
	return nil
}

// Transaction is valid only for the trusted synchronous callback. It is not
// administrator authorization, a settings writer or an arbitrary-user SQL API.
type Transaction struct {
	owner   *portal.Accounts
	conn    *sql.Conn
	current Snapshot
	write   bool
	active  atomic.Bool
}

// Standard formatting never traverses the private provider snapshot.
func (t *Transaction) String() string {
	if t == nil {
		return "paymentconfig.Transaction<nil>"
	}
	return fmt.Sprintf("paymentconfig.Transaction{active:%t,write:%t}", t.active.Load(), t.write)
}
func (t *Transaction) GoString() string { return t.String() }

func (t *Transaction) Connection() (*sql.Conn, error) {
	if t == nil || !t.active.Load() {
		return nil, unavailable()
	}
	return t.conn, nil
}
func (t *Transaction) Snapshot() Snapshot {
	if t == nil || !t.active.Load() {
		return Snapshot{}
	}
	return t.current
}

// currentOnConnection reads only the fixed canonical payments namespace using
// the actual transaction owner's existing cipher. No pool read, setup or write.
func currentOnConnection(c *sql.Conn, owner *portal.Accounts) (Snapshot, error) {
	if c == nil || owner == nil {
		return Snapshot{}, unavailable()
	}
	var value any
	err := c.QueryRowContext(context.Background(), `SELECT value FROM main.settings WHERE name='payments'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return NormalizeProvider(defaultProvider(), true)
	}
	token, text := value.(string)
	if err != nil || !text || len(token) > 65536 {
		return Snapshot{}, unavailable()
	}
	plain, err := owner.CipherDecrypt(token)
	if err != nil {
		return Snapshot{}, unavailable()
	}
	settings, err := readStrict(plain)
	if err != nil {
		return Snapshot{}, unavailable()
	}
	provider, err := providerConfig(settings, "stripe")
	if err != nil {
		return Snapshot{}, unavailable()
	}
	return NormalizeProvider(provider, true)
}
func (t *Transaction) RequireCurrent(expected Snapshot) error {
	fail := func() error { return failure("Canonical merchant configuration changed or is unavailable") }
	if t == nil || !t.active.Load() || !t.write || !expected.valid {
		return fail()
	}
	fresh, e := currentOnConnection(t.conn, t.owner)
	if e != nil || !fresh.valid || fresh != expected || !fresh.enabled || !fresh.collection {
		return fail()
	}
	tables, e := RequireMoneySchema(context.Background(), t.conn)
	if e != nil || len(tables) == 0 {
		return fail()
	}
	return nil
}

func (t *Transaction) RotationSafe() error {
	if t == nil || !t.active.Load() || !t.write {
		return unavailable()
	}
	return RequireRotationSafe(context.Background(), t.conn)
}
func (r *Reader) With(provider string, write bool, fn func(*Transaction) error) error {
	if e := r.gate(); e != nil {
		return e
	}
	// This is the operator Stripe adapter, not the software NOW service.
	if provider != "stripe" {
		return failure("Unsupported operator payment provider")
	}
	if fn == nil {
		return unavailable()
	}
	return r.owner.WithPaymentSettings(write, func(c *sql.Conn, raw []byte, found bool) error {
		settings := Object{}
		if found {
			var e error
			settings, e = readStrict(raw)
			if e != nil {
				return e
			}
		}
		v, e := providerConfig(settings, provider)
		if e != nil {
			return e
		}
		s, e := NormalizeProvider(v, false)
		if e != nil {
			return e
		}
		t := &Transaction{owner: r.owner, conn: c, current: s, write: write}
		t.active.Store(true)
		defer t.active.Store(false)
		return fn(t)
	})
}
func (r *Reader) Read(provider string) (Snapshot, error) {
	var out Snapshot
	e := r.With(provider, false, func(t *Transaction) error { out = t.Snapshot(); return nil })
	if e != nil {
		return Snapshot{}, e
	}
	return out, nil
}
