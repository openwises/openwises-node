package paymentconfig

import (
	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/portal"
)

// RequireOwner checks concrete storage composition only, never user/admin/KYC.
func (r *Reader) RequireOwner(a *portal.Accounts) error {
	if r == nil || a == nil || r.owner != a {
		return unavailable()
	}
	return nil
}

// ReceiptConfig is an opaque server-side protocol capability; collection flags
// may be OFF while prior receipts still need recording. No credentials export.
func (s Snapshot) ReceiptConfig() (paymentprotocol.Config, error) {
	if !s.valid || s.secret == "" || s.key == "" || s.profile == "" {
		return paymentprotocol.Config{}, failure("A verified merchant connection is required")
	}
	return s.ProtocolConfig()
}

// RequireReceiptContext compares stored nonsecret references with this immutable
// private snapshot. Matching integrity is not merchant/customer authorization.
func (s Snapshot) RequireReceiptContext(profile, environment, contractHash, contextHash string) error {
	env := "live"
	if s.test {
		env = "test"
	}
	want, e := paymentprotocol.OrderContextHash("stripe", s.profile, env, contractHash)
	if !s.valid || e != nil || profile != s.profile || environment != env || contextHash != want {
		return failure("Receipt merchant or order context mismatch")
	}
	return nil
}
