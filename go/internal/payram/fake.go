package payram

import (
	"context"
	"errors"
	"strconv"
	"sync"
)

// Fake is an in-memory PayRam server for tests and local previews. It
// never touches the network.
type Fake struct {
	mu       sync.Mutex
	invoices map[string]*Invoice
	n        int
	// PingErr / CreateErr make the calls fail.
	PingErr, CreateErr error
	// Now stamps expiries (nil = 0 + ExpiresIn).
	Now func() int64
	// Calls counts CreateInvoice calls; Created keeps the requests.
	Calls   int
	Created []InvoiceRequest
	Pings   int
	// LastConfig is the configuration of the last call (tests check
	// that the unsealed key arrived).
	LastConfig Config
}

// NewFake returns an empty Fake.
func NewFake() *Fake { return &Fake{invoices: map[string]*Invoice{}} }

// CreateInvoice stores a pending invoice paying 1 crypto unit per fiat
// minor unit / 100 (USDT-like).
func (f *Fake) CreateInvoice(_ context.Context, cfg Config, r InvoiceRequest) (Invoice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LastConfig = cfg
	f.Calls++
	f.Created = append(f.Created, r)
	if f.CreateErr != nil {
		return Invoice{}, f.CreateErr
	}
	f.n++
	coin, network := "USDT", "TRON"
	if len(r.Accepted) > 0 {
		for i := 0; i < len(r.Accepted[0]); i++ {
			if r.Accepted[0][i] == ':' {
				coin, network = r.Accepted[0][:i], r.Accepted[0][i+1:]
			}
		}
	}
	now := int64(0)
	if f.Now != nil {
		now = f.Now()
	}
	inv := &Invoice{ID: "pr_fake" + strconv.Itoa(f.n), Reference: r.Reference, Status: StatusPending,
		AmountMinor: r.AmountMinor, Currency: r.Currency, PayURL: "https://pay.example.test/i/pr_fake" + strconv.Itoa(f.n),
		Address: "TFakeAddress000000000000000000" + strconv.Itoa(f.n), Coin: coin, Network: network,
		AmountCrypto: MajorAmount(r.AmountMinor, "usd"), ExpiresAt: now + r.ExpiresIn, RequiredConfirmations: 1}
	f.invoices[inv.ID] = inv
	return *inv, nil
}

// GetInvoice returns the stored invoice.
func (f *Fake) GetInvoice(_ context.Context, cfg Config, id string) (Invoice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LastConfig = cfg
	inv, ok := f.invoices[id]
	if !ok {
		return Invoice{}, errors.New("payram: not found")
	}
	return *inv, nil
}

// Ping counts and answers PingErr.
func (f *Fake) Ping(_ context.Context, cfg Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LastConfig = cfg
	f.Pings++
	return f.PingErr
}

// VerifyWebhook is the real signature check.
func (f *Fake) VerifyWebhook(secret, body []byte, header func(string) string) (Event, error) {
	return VerifyWebhook(secret, body, header)
}

// Set changes an invoice (tests: payment arrives, confirmations grow,
// expiry). It reports whether the invoice exists.
func (f *Fake) Set(id string, change func(*Invoice)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	inv, ok := f.invoices[id]
	if ok {
		change(inv)
	}
	return ok
}

// Pay marks id paid in full with confirmations.
func (f *Fake) Pay(id string, confirmations int64) bool {
	return f.Set(id, func(inv *Invoice) {
		inv.PaidCrypto = inv.AmountCrypto
		inv.Confirmations = confirmations
		inv.Status = StatusConfirming
		if confirmations >= inv.RequiredConfirmations {
			inv.Status = StatusConfirmed
		}
	})
}
