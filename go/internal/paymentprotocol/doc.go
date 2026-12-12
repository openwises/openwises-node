// Package paymentprotocol is the unmounted hosted-payment protocol port.
// All API, owner and HTTP ports are explicit. It does not own account authority,
// storage, retry/release, balances, entitlements, refunds or financial activation.
// Errors can follow API/callback side effects; preserve the actual ordered trace.
package paymentprotocol
