package hub

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/portal"
)

// WebsiteInstanceAccounts ports instance_accounts.WebsiteInstanceAccounts:
// the unmounted adapter for the website Accounts service. It also
// satisfies the hub Accounts interface and the directory AccountsPort.
type WebsiteInstanceAccounts struct {
	Accounts *portal.Accounts
	StampKey []byte
}

func NewWebsiteInstanceAccounts(accounts *portal.Accounts, stampKey []byte) (*WebsiteInstanceAccounts, error) {
	if accounts.Plane != portal.PlaneCombined && accounts.Plane != portal.PlaneCustomer {
		return nil, errors.New("Customer account plane required")
	}
	if len(stampKey) < 32 {
		return nil, errors.New("Injected purpose-specific stamp key required")
	}
	return &WebsiteInstanceAccounts{Accounts: accounts, StampKey: stampKey}, nil
}

// DB implements hub Accounts.
func (a *WebsiteInstanceAccounts) DB() *sql.DB { return a.Accounts.DB() }

// Now implements hub Accounts.
func (a *WebsiteInstanceAccounts) Now() int64 { return a.Accounts.Now() }

// CipherEncrypt implements hub Accounts.
func (a *WebsiteInstanceAccounts) CipherEncrypt(plain []byte) (string, error) {
	return a.Accounts.CipherEncrypt(plain)
}

// CipherDecrypt implements hub Accounts.
func (a *WebsiteInstanceAccounts) CipherDecrypt(sealed string) ([]byte, error) {
	return a.Accounts.CipherDecrypt(sealed)
}

// Account ports the adapter's account(): only existing buyer accounts
// that are verified and not disabled.
func (a *WebsiteInstanceAccounts) Account(uid string) *portal.Account {
	row := a.Accounts.Account(uid)
	if row == nil || row.Role != "buyer" || !row.Verified || row.Disabled {
		return nil
	}
	return row
}

// AccountExists adapts Account for authority/directory consumers.
func (a *WebsiteInstanceAccounts) AccountExists(uid string) bool { return a.Account(uid) != nil }

// Session ports the adapter's session(): the canonical implementation
// validates expiry, disabled/verified status and the correct realm.
// Never accept a request-supplied uid or role.
func (a *WebsiteInstanceAccounts) Session(handle string) (map[string]any, error) {
	session, replacement, err := a.Accounts.Session(handle)
	if err != nil {
		return nil, nil
	}
	if replacement != "" || session.UID == "" || a.Account(session.UID) == nil {
		return nil, nil
	}
	return map[string]any{
		"uid": session.UID, "auth_at": session.AuthAt, "csrf": session.CSRF,
	}, nil
}

// LoadAccount ports the adapter's load_account(): the identity account
// view whose password stamp is an HMAC over the framed identity tuple.
func (a *WebsiteInstanceAccounts) LoadAccount(c *identity.Conn, uid any) (*identity.Account, error) {
	uidStr, _ := uid.(string)
	row := a.Account(uidStr)
	if row == nil {
		return nil, nil
	}
	framed := canonicalJSON([]any{"website-instance-identity-v1", uidStr, row.Password})
	mac := hmac.New(sha256.New, a.StampKey)
	mac.Write([]byte(framed))
	return &identity.Account{
		Subject: uidStr, Status: "active", ExpiresAt: nil,
		PasswordStamp: hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

// RegisteredAuthority ports instance_directory.RegisteredAuthority:
// the trusted projection requiring an existing paid binding AND an
// activated, live registration.
type RegisteredAuthority struct {
	Service Service
}

func NewRegisteredAuthority(service Service) *RegisteredAuthority {
	return &RegisteredAuthority{Service: service}
}

// Snapshot implements connectivity.RegistryAuthority.
func (a *RegisteredAuthority) Snapshot(instanceID string) (*connectivity.AuthoritySnapshot, error) {
	service := a.Service
	if err := service.Gate(); err != nil {
		return nil, err
	}
	store := service.Store()
	var result *connectivity.AuthoritySnapshot
	err := store.WithConn(func(c *identity.Conn) error {
		row, err := registrationRow(c, store, instanceID)
		if err != nil || row == nil {
			return err
		}
		snapshot, err := service.Snapshot(c, instanceID, store.Now(), false)
		if err != nil {
			// An unavailable authority cannot maintain public
			// eligibility (Python swallows this to None).
			return nil
		}
		b := snapshot.Binding
		if row.Str("owner_id") != b.OwnerID || row.Str("order_id") != b.OrderID ||
			row.Str("license_id") != b.LicenseID || snapshot.Revision < row.Int("binding_revision") {
			return nil
		}
		deviceID := row.Str("device_id")
		var cursor *identity.DeviceCursor
		for i := 0; i < 100; i++ {
			limit := int64(100)
			page, err := store.DevicesForOwner(b.OwnerID, identity.PageRequest{Before: cursor, Limit: &limit})
			if err != nil {
				return err
			}
			for _, device := range page.Devices {
				if device.ID == deviceID {
					if device.Status == "connected" {
						bindingCopy := b
						result = &connectivity.AuthoritySnapshot{
							Status: snapshot.Status, EntitlementEnd: snapshot.EntitlementEnd,
							Revision: snapshot.Revision, Binding: &bindingCopy,
						}
					}
					return nil
				}
			}
			cursor = page.Next
			if cursor == nil {
				return nil
			}
		}
		return nil // Bounded lookup, fail closed.
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// PrepareRegisteredInstall ports instance_directory
// .prepare_registered_install: browser owner consent after existing
// PKCE/DPoP enrollment/exchange. The canonical-authority identity
// requirement is a composition invariant here: the caller passes the
// RegisteredAuthority the registry itself was built with.
func PrepareRegisteredInstall(authority *RegisteredAuthority, registry *connectivity.Registry, handle, origin, csrf, instanceID string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error) {
	owner, err := authority.Service.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	return registry.Enroll(instanceID, owner, local, routerWAN, observedEgress, consent)
}

var _ licensing.AuthoritySnapshot
