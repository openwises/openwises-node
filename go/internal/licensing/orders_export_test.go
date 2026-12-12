package licensing

// #39 phase B: test-only export for the seat-order delivery assembly
// test (package licensing_test): the connected synthetic instance-A of
// NewOffersEnv plus its owner and the store clock.

import "testing"

type OrdersEnv struct {
	*OffersEnv
	Owner string
	Now   func() int64
}

// NewOrdersEnv builds an enrolled, connected instance-A.
func NewOrdersEnv(t *testing.T) *OrdersEnv {
	t.Helper()
	env := NewOffersEnv(t)
	return &OrdersEnv{OffersEnv: env, Owner: enrollOwner, Now: env.Service.Store.Now}
}
