package hub

import (
	"errors"
	"fmt"
	"regexp"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// claims.go ports order_instance_claims.py (round 7): the
// owner-confirmed software instance claim. Slot reservation and the
// canonical binding share one transaction on the one canonical
// account/authority database, exactly as the Python constructor
// invariant requires (NewClaims verifies the database identity the
// way hub's sameDatabase helper defines it).

var (
	opaqueIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	contextHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func claimPermission(message string) error {
	return fmt.Errorf("%w: %s", identity.ErrPermission, message)
}

// Claims is OrderInstanceClaims: accounts, authority and service
// over one canonical store.
type Claims struct {
	A         Accounts
	Authority *licensing.Authority
	Service   Service
}

// NewClaims builds Claims after checking the Python constructor's
// canonical-database invariant between the accounts handle and the
// authority's handle (the service's store is bound to the same
// accounts store by the hub assembly).
func NewClaims(accounts Accounts, authority *licensing.Authority, service Service) (*Claims, error) {
	db, err := authority.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	if !sameDatabase(accounts.DB(), db) {
		return nil, errors.New("One canonical account/authority transaction required")
	}
	return &Claims{A: accounts, Authority: authority, Service: service}, nil
}

// Claim ports OrderInstanceClaims.claim: the snapshot for the
// claimed (or renewed) binding.
func (c *Claims) Claim(handle, origin, csrf, orderID, instanceID string) (*licensing.AuthoritySnapshot, error) {
	owner, err := c.Service.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	return c.claim(owner, orderID, instanceID, false)
}

// ClaimForOwner is Claim for an owner already authenticated by the
// caller (the single-use node install code, nodeinstall): the same
// customer, license, capacity and occupancy rules in one transaction.
func (c *Claims) ClaimForOwner(owner, orderID, instanceID string) (*licensing.AuthoritySnapshot, error) {
	return c.claim(owner, orderID, instanceID, true)
}

// claim is the shared body; viaCode marks the install-code path. Tier
// licenses (licensing.TierProductRef) are claimed only through install
// codes, where the one-free-node-per-device checks run (owner
// 2026-11-11); the manual order-id claim refuses them.
func (c *Claims) claim(owner, orderID, instanceID string, viaCode bool) (*licensing.AuthoritySnapshot, error) {
	if owner == "" {
		return nil, claimPermission("Existing active customer required")
	}
	if !opaqueIDRe.MatchString(orderID) || !opaqueIDRe.MatchString(instanceID) {
		return nil, errors.New("Opaque order and instance identifiers required")
	}
	now := c.A.Now()
	store := c.Service.Store()
	var out *licensing.AuthoritySnapshot
	err := store.WithConn(func(conn *identity.Conn) error {
		if err := conn.BeginImmediate(); err != nil {
			return err
		}
		if err := store.RequireSiteAllowed(conn); err != nil {
			return err
		}
		buyer, err := conn.QueryRow(`SELECT role,verified,disabled FROM accounts WHERE id=?`, owner)
		if err != nil {
			return err
		}
		if buyer == nil || buyer.Str("role") != "buyer" || buyer.Int("verified") == 0 || buyer.Int("disabled") != 0 {
			return claimPermission("Existing active customer required")
		}
		license, err := conn.QueryRow(`SELECT * FROM central_order_licenses WHERE order_id=? AND owner_id=?`, orderID, owner)
		if err != nil {
			return err
		}
		if license == nil || license.Int("entitlement_end") <= now || license.Int("revision") < 1 ||
			license.Int("max_instances") < 1 || license.Int("max_instances") > 100 ||
			!contextHash.MatchString(license.Str("context_hash")) {
			return claimPermission("Active delivered software license required")
		}
		binding := licensing.Binding{
			OwnerID: owner, OrderID: orderID,
			LicenseID: license.Str("license_id"), InstanceID: instanceID,
		}
		existing, err := c.Authority.Load(conn, instanceID)
		if err != nil {
			return err
		}
		tier := license.Str("product_ref") == licensing.TierProductRef
		if tier && !viaCode {
			return claimPermission("Tier licenses are claimed with an install code from the user center")
		}
		if existing != nil {
			if existing.Binding != binding || existing.Status != "active" {
				return claimPermission("Occupied or revoked instance cannot be reassigned")
			}
			if tier {
				// Tier bindings are renewed only by the tier sync,
				// within the tier's slots (licensing/tierslots.go).
				out = existing
				return nil
			}
			end := existing.EntitlementEnd
			if license.Int("entitlement_end") > end {
				end = license.Int("entitlement_end")
			}
			if end != existing.EntitlementEnd {
				revision := existing.Revision + 1
				if license.Int("revision") > revision {
					revision = license.Int("revision")
				}
				snapshot := &licensing.AuthoritySnapshot{
					Binding: binding, Revision: revision,
					EntitlementEnd: end, Status: "active",
				}
				if err := c.Authority.InstallApprovedOn(conn, snapshot, &existing.Revision); err != nil {
					return err
				}
				out = snapshot
				return nil
			}
			out = existing
			return nil
		}
		// Revoked/expired registrations retain their slot/tombstone;
		// the count below includes them, as in Python. A tier license
		// counts only live bindings (licensing.UsedSlotsSQL).
		usedQuery := `SELECT count(*) AS n FROM license_authority_bindings WHERE license_id=?`
		usedArgs := []any{license.Str("license_id")}
		if tier {
			usedQuery += ` AND status='active' AND entitlement_end>?`
			usedArgs = append(usedArgs, now)
		}
		usedRow, err := conn.QueryRow(usedQuery, usedArgs...)
		if err != nil {
			return err
		}
		if usedRow.Int("n") >= license.Int("max_instances") {
			return claimPermission("Software instance capacity reached")
		}
		snapshot := &licensing.AuthoritySnapshot{
			Binding: binding, Revision: license.Int("revision"),
			EntitlementEnd: license.Int("entitlement_end"), Status: "active",
		}
		if err := c.Authority.InstallApprovedOn(conn, snapshot, nil); err != nil {
			return err
		}
		out = snapshot
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
