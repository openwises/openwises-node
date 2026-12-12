package licensing

// Tier node slots (owner decision 2026-11-11). Choosing the platform fee
// tier grants the sharer a software license without a payment order:
// one central_order_licenses row per account (product_ref
// TierProductRef, order id TierOrderID), max_instances = TierFreeSlots
// on the Free tier and TierAnnualSlots while the Annual tier is active.
// The grant, the slot changes and the renewals are written by
// portal.Accounts.SyncTierLicense (idempotent, audited).
//
// Slot rule for tier licenses (differs from paid licenses, whose
// revoked/expired bindings keep their slot): a slot is used by a
// binding that is active and not past its entitlement end. A binding
// that is not renewed (a downgrade left more nodes than slots) keeps
// running until its own end and then frees its slot. Tier bindings
// are renewed only by the tier sync (TierTerm rolling term), at most
// max_instances of them; a repeat claim never extends one.

import (
	"crypto/sha256"
	"encoding/hex"
)

const (
	// TierProductRef marks a tier-granted license.
	TierProductRef = "openwises-tier"
	// TierFreeSlots / TierAnnualSlots are the node slots per tier.
	TierFreeSlots   int64 = 1
	TierAnnualSlots int64 = 3
	// SharerNodeSlots: node slots of every sharer since the tiers were
	// retired (2026-11-21, sharers pay nothing): the former Annual size.
	SharerNodeSlots int64 = 3
	// TestAccountNodeSlots: node slots of a smoke-/e2e- test account with
	// the account feature test_node_slots on (parallel KVM chains).
	TestAccountNodeSlots int64 = 8
	// TierTerm is the rolling license term; the sync extends it once
	// less than TierRenewBefore is left.
	TierTerm        int64 = 30 * 86400
	TierRenewBefore int64 = 15 * 86400
)

// TierOrderID is the stable order id of uid's tier license (opaque,
// [A-Za-z0-9_-]).
func TierOrderID(uid string) string {
	sum := sha256.Sum256([]byte("openwises-tier-order:" + uid))
	return "tier-" + hex.EncodeToString(sum[:16])
}

// TierContextHash is the tier license's context hash (64 hex).
func TierContextHash(uid string) string {
	sum := sha256.Sum256([]byte("openwises-tier-context:" + uid))
	return hex.EncodeToString(sum[:])
}

// UsedSlotsSQL counts the bindings that use a slot of license l (alias
// l, with product_ref and license_id). It takes two arguments:
// TierProductRef and now.
const UsedSlotsSQL = `(SELECT count(*) FROM license_authority_bindings b WHERE b.license_id=l.license_id
 AND (l.product_ref<>? OR (b.status='active' AND b.entitlement_end>?)))`
