// Package paymentconfig is the default-off backend reader and producer fence
// for the existing encrypted payments record. It borrows the real Accounts
// connection/cipher; it creates no DB, keys, schema, settings, admin or HTTP path.
// Its transaction callback is trusted storage capability, never user authority.
package paymentconfig
