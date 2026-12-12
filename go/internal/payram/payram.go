// Package payram is the small client the centre uses to take crypto
// payments through a self-hosted PayRam server (-15y), as an
// alternative to Stripe for one seat period.
//
// Everything the centre needs is behind Client: CreateInvoice (one
// payment request for one order), GetInvoice (the server's current view
// of it: status, confirmations, amount received), Ping (a cheap
// authenticated read for 「测试连接」) and VerifyWebhook (the HMAC
// signature of a webhook body). The HTTP shape lives in http.go only;
// Fake (fake.go) is the in-memory server the tests use.
//
// TO BE VERIFIED AGAINST THE REAL PAYRAM API BEFORE ENABLING: the paths,
// field names, status words and the signature header in http.go are a
// minimal REST design, not taken from PayRam documentation. The admin
// enable switch stays off until a real 「测试连接」 passed in the last
// 24 hours, and the checkout shows nothing crypto until then, so a wrong
// guess here cannot take a payment.
//
// The webhook is only a wake-up call: after the signature check the
// centre reads the invoice back with GetInvoice and acts on that answer
// (status, confirmations, amount), so a replayed or reordered webhook
// cannot provision a seat on its own.
package payram

import (
	"context"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

// Invoice statuses as the centre understands them (the HTTP layer maps
// the server's words onto these).
const (
	StatusPending    = "pending"    // waiting for a payment
	StatusConfirming = "confirming" // payment seen, not enough confirmations yet
	StatusConfirmed  = "confirmed"  // paid in full and confirmed
	StatusUnderpaid  = "underpaid"  // less than the amount arrived
	StatusExpired    = "expired"    // expired without a (full) payment
	StatusFailed     = "failed"     // cancelled / failed on the server
)

// Config is how to reach one PayRam server. APIKey is plaintext only in
// memory (the store keeps it sealed); it never appears in an error.
type Config struct {
	BaseURL string
	APIKey  string
}

// InvoiceRequest is one payment request: AmountMinor of Currency (fiat,
// minor units), payable in one of Accepted ("COIN:NETWORK").
type InvoiceRequest struct {
	Reference   string // the centre's order ref (sco_…)
	AmountMinor int64
	Currency    string // ISO 4217, lower case
	Accepted    []string
	Description string
	CallbackURL string
	ExpiresIn   int64 // seconds
}

// Invoice is the server's view of one payment request.
type Invoice struct {
	ID        string
	Reference string
	Status    string
	// Fiat amount and currency of the request (empty/0 when the server
	// does not echo them).
	AmountMinor int64
	Currency    string
	// Where and how much to pay.
	PayURL       string
	Address      string
	Coin         string
	Network      string
	AmountCrypto string // decimal string, e.g. "12.345678"
	PaidCrypto   string // decimal string received so far ("" = none)
	ExpiresAt    int64  // unix seconds
	// Confirmations of the payment transaction and how many the server
	// itself requires (0 = not stated).
	Confirmations         int64
	RequiredConfirmations int64
}

// Client is a PayRam server.
type Client interface {
	CreateInvoice(ctx context.Context, cfg Config, req InvoiceRequest) (Invoice, error)
	GetInvoice(ctx context.Context, cfg Config, id string) (Invoice, error)
	// Ping makes one cheap authenticated read (connection test).
	Ping(ctx context.Context, cfg Config) error
	// VerifyWebhook checks the signature of a webhook body and returns
	// the event id and the invoice id it is about.
	VerifyWebhook(secret, body []byte, header func(string) string) (Event, error)
}

// Event is the verified part of a webhook: which invoice to read again.
type Event struct {
	ID        string // event id (idempotency)
	InvoiceID string
	Reference string
}

// ErrSignature: the webhook signature is missing or wrong.
var ErrSignature = errors.New("payram: bad webhook signature")

var (
	idRe     = regexp.MustCompile(`\A[A-Za-z0-9_.:-]{1,128}\z`)
	cryptoRe = regexp.MustCompile(`\A[0-9]{1,20}(\.[0-9]{1,18})?\z`)
	coinRe   = regexp.MustCompile(`\A[A-Z0-9]{2,10}:[A-Z0-9]{2,16}\z`)
)

// ValidID reports whether id is an acceptable invoice or event id.
func ValidID(id string) bool { return idRe.MatchString(id) }

// ValidAmount reports whether s is a crypto decimal amount.
func ValidAmount(s string) bool { return cryptoRe.MatchString(s) }

// Coins are the coin/network pairs the admin can accept (to be checked
// against what the PayRam server really offers before enabling).
var Coins = []struct{ Code, Label string }{
	{"USDT:TRON", "USDT · TRON (TRC-20)"},
	{"USDT:ETH", "USDT · Ethereum (ERC-20)"},
	{"USDC:ETH", "USDC · Ethereum (ERC-20)"},
	{"USDC:BASE", "USDC · Base"},
	{"USDT:POLYGON", "USDT · Polygon"},
	{"BTC:BTC", "Bitcoin"},
	{"ETH:ETH", "Ether · Ethereum"},
}

// KnownCoin reports whether code is one of Coins.
func KnownCoin(code string) bool {
	if !coinRe.MatchString(code) {
		return false
	}
	for _, c := range Coins {
		if c.Code == code {
			return true
		}
	}
	return false
}

// CoinLabel is the display name of a code (the code itself when unknown).
func CoinLabel(code string) string {
	for _, c := range Coins {
		if c.Code == code {
			return c.Label
		}
	}
	return code
}

// AtLeast reports whether decimal amount got >= want (both valid
// decimals; false otherwise).
func AtLeast(got, want string) bool {
	if !ValidAmount(got) || !ValidAmount(want) {
		return false
	}
	g, ok1 := new(big.Rat).SetString(got)
	w, ok2 := new(big.Rat).SetString(want)
	return ok1 && ok2 && g.Cmp(w) >= 0
}

// zeroDecimal currencies have no minor unit.
var zeroDecimal = map[string]bool{"jpy": true, "krw": true, "vnd": true}

// MajorAmount renders minor units as a decimal string in the major unit
// ("1234" usd → "12.34", "500" jpy → "500").
func MajorAmount(minor int64, currency string) string {
	if minor < 0 {
		minor = 0
	}
	if zeroDecimal[strings.ToLower(currency)] {
		return big.NewInt(minor).String()
	}
	whole, frac := minor/100, minor%100
	f := big.NewInt(frac).String()
	if len(f) < 2 {
		f = "0" + f
	}
	return big.NewInt(whole).String() + "." + f
}

// MinorAmount parses a major-unit decimal back into minor units
// (ok=false when it has more decimals than the currency has).
func MinorAmount(s, currency string) (int64, bool) {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(s))
	if !ok || r.Sign() < 0 {
		return 0, false
	}
	if !zeroDecimal[strings.ToLower(currency)] {
		r.Mul(r, big.NewRat(100, 1))
	}
	if !r.IsInt() || !r.Num().IsInt64() {
		return 0, false
	}
	return r.Num().Int64(), true
}
