// Package hub ports the website instance hub orchestration
// (Python baseline: Gitea main a0e6dd2): instance_network_reports
// (NetworkReports + ProviderScheduler), instance_lifecycle
// (PaidEntitlementSync + InstanceRecovery), order_licenses
// (OrderLicenses), instance_tunnels (TunnelBroker), instance_https_probe
// (HTTPSProofTransport + InstanceHTTPSVerifier), instance_accounts
// (WebsiteInstanceAccounts) and the RegisteredAuthority /
// PrepareRegisteredInstall composition from instance_directory and
// instance_runtime_factory.
package hub

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// Accounts is the hub's slice of the website accounts store: the same
// database handle the identity store uses, a clock, and the portal
// cipher (Python accounts.db / .now / .cipher).
type Accounts interface {
	DB() *sql.DB
	Now() int64
	CipherEncrypt(plaintext []byte) (string, error)
	CipherDecrypt(sealed string) ([]byte, error)
}

// Service is the hub's slice of licensing.InstanceService, matching the
// Python call sites (service.owner / .snapshot / .proof / .preview /
// .store). The concrete *licensing.InstanceService satisfies it via the
// hub seams added in this round.
type Service interface {
	Owner(handle, origin, csrf string) (string, error)
	Gate() error
	Preview(handle, origin, csrf, requestID string) (*licensing.PreviewResult, error)
	Snapshot(c *identity.Conn, instanceID string, now int64, requireActive bool) (*licensing.AuthoritySnapshot, error)
	Proof(rawProof, path string, access *string, peer string) (*identity.Proof, error)
	Store() *identity.Store
}

// serviceAdapter binds a concrete InstanceService to Service.
type serviceAdapter struct{ svc *licensing.InstanceService }

func (a serviceAdapter) Owner(h, o, c string) (string, error) { return a.svc.Owner(h, o, c) }
func (a serviceAdapter) Gate() error                          { return a.svc.Gate() }
func (a serviceAdapter) Preview(h, o, c, r string) (*licensing.PreviewResult, error) {
	return a.svc.Preview(h, o, c, r)
}
func (a serviceAdapter) Snapshot(c *identity.Conn, id string, now int64, ra bool) (*licensing.AuthoritySnapshot, error) {
	return a.svc.Snapshot(c, id, now, ra)
}
func (a serviceAdapter) Proof(raw, path string, access *string, peer string) (*identity.Proof, error) {
	return a.svc.Proof(raw, path, access, peer)
}
func (a serviceAdapter) Store() *identity.Store { return a.svc.Store }

// AdaptService wraps a concrete instance service for hub consumers.
func AdaptService(svc *licensing.InstanceService) Service { return serviceAdapter{svc} }

// sameDatabase reports whether two handles reach the same SQLite
// database. Python's constructors compare the db factory callables
// (`service.store.db is accounts.db`); Go store factories mint a
// fresh handle per operation — the identity Conn closes its handle
// when a transaction settles — so handle identity cannot carry the
// check and the database file identity does instead. Pointer-equal
// handles trivially match; in-memory databases match only by pointer.
func sameDatabase(a, b *sql.DB) bool {
	if a == b {
		return true
	}
	fileOf := func(db *sql.DB) string {
		rows, err := db.Query(`PRAGMA database_list`)
		if err != nil {
			return ""
		}
		defer rows.Close()
		for rows.Next() {
			var seq int
			var name string
			var file sql.NullString
			if err := rows.Scan(&seq, &name, &file); err != nil {
				return ""
			}
			if name == "main" {
				return file.String
			}
		}
		return ""
	}
	fa, fb := fileOf(a), fileOf(b)
	return fa != "" && fa == fb
}

func pairing(code string, status int) *identity.PairingError {
	return identity.NewPairingError(code, status)
}

// registrationRow loads the pinned instance_registrations row.
func registrationRow(c *identity.Conn, store *identity.Store, instanceID string) (*identity.Row, error) {
	row, err := c.QueryRow(`SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=?`,
		store.Origin, store.SiteID, instanceID)
	if err != nil {
		return nil, err
	}
	return row, nil
}

// canonicalJSON renders values the way Python json.dumps(...,
// sort_keys=True, separators=(',',':')) does for the scalar shapes the
// hub hashes: sorted object keys, compact separators, no HTML
// escaping, non-ASCII as \uXXXX (ensure_ascii).
func canonicalJSON(value any) string {
	var b strings.Builder
	writeCanonical(&b, value)
	return b.String()
}

func writeCanonical(b *strings.Builder, value any) {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeCanonicalString(b, v)
	case int64:
		b.WriteString(strconv.FormatInt(v, 10))
	case int:
		b.WriteString(strconv.Itoa(v))
	case []string:
		b.WriteByte('[')
		for i, s := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, s)
		}
		b.WriteByte(']')
	case []any:
		b.WriteByte('[')
		for i, s := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, s)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, k)
			b.WriteByte(':')
			writeCanonical(b, v[k])
		}
		b.WriteByte('}')
	default:
		raw, _ := json.Marshal(v)
		b.Write(raw)
	}
}

func writeCanonicalString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			const hexd = "0123456789abcdef"
			b.WriteString(`\u00`)
			b.WriteByte(hexd[(r>>4)&15])
			b.WriteByte(hexd[r&15])
		case r < 0x80:
			b.WriteRune(r)
		default:
			// Python ensure_ascii escapes all non-ASCII, using
			// surrogate pairs outside the BMP.
			if r > 0xFFFF {
				r -= 0x10000
				writeU16(b, 0xD800+(r>>10))
				writeU16(b, 0xDC00+(r&0x3FF))
			} else {
				writeU16(b, r)
			}
		}
	}
	b.WriteByte('"')
}

func writeU16(b *strings.Builder, v rune) {
	const hexd = "0123456789abcdef"
	b.WriteString(`\u`)
	b.WriteByte(hexd[(v>>12)&15])
	b.WriteByte(hexd[(v>>8)&15])
	b.WriteByte(hexd[(v>>4)&15])
	b.WriteByte(hexd[v&15])
}
