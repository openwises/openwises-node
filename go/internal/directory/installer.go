package directory

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"openwises/platform/internal/licensing"
)

// HostnameCountry ports instance_directory.hostname_country: the
// preselected listing country from an allocated node hostname
// (n<cc><32 hex>.<zone>); only canonical list codes preselect.
func HostnameCountry(hostname string) string {
	label := strings.Split(hostname, ".")[0]
	if len(label) >= 3 && label[0] == 'n' {
		code := strings.ToUpper(label[1:3])
		if _, ok := Countries[code]; ok {
			return code
		}
	}
	return "ZZ"
}

// RegistryPort is the connectivity registry surface the installer
// directory consumes (Python InstallerDirectory.registry).
type RegistryPort interface {
	Authority(instanceID string) *licensing.AuthoritySnapshot
	PublicEntry(instanceID string) (map[string]any, error)
}

// InstallerDirectory ports instance_directory.InstallerDirectory: the
// thin adapter between the connectivity registry and the directory.
// Publisher and public reader must be this same adapter.
type InstallerDirectory struct {
	*Directory
	Registry           RegistryPort
	Enabled            bool
	promotionAuthority func(string, string) bool
}

// NewInstallerDirectory creates the adapter and its link table.
func NewInstallerDirectory(accounts AccountsPort, registry RegistryPort, enabled bool) (*InstallerDirectory, error) {
	base, err := NewDirectory(accounts)
	if err != nil {
		return nil, err
	}
	if _, err := accounts.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_directory_links(
                instance_id TEXT PRIMARY KEY,site_id TEXT UNIQUE NOT NULL,
                owner_id TEXT NOT NULL,operation TEXT NOT NULL)`); err != nil {
		return nil, err
	}
	inst := &InstallerDirectory{Directory: base, Registry: registry, Enabled: enabled}
	base.publicOverride = inst.Public
	base.promotionGate = inst.promotionAllowed
	return inst, nil
}

// SiteIDFor ports InstallerDirectory.site_id.
func SiteIDFor(instanceID string) string {
	sum := sha256.Sum256([]byte(instanceID))
	return "instance-" + hex.EncodeToString(sum[:])
}

type directoryLink struct {
	SiteID    string
	OwnerID   string
	Operation string
}

func (d *InstallerDirectory) link(instanceID string) (*directoryLink, error) {
	var link directoryLink
	err := d.a.DB().QueryRow(`SELECT site_id,owner_id,operation FROM instance_directory_links WHERE instance_id=?`,
		instanceID).Scan(&link.SiteID, &link.OwnerID, &link.Operation)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

// Publish ports InstallerDirectory.publish.
func (d *InstallerDirectory) Publish(instanceID, hostname, operation string, checkedAt int64) error {
	if !d.Enabled {
		return errors.New("Installer directory disabled")
	}
	snapshot := d.Registry.Authority(instanceID)
	if snapshot == nil {
		return errors.New("Live registered binding required")
	}
	owner := snapshot.Binding.OwnerID
	siteID := SiteIDFor(instanceID)
	hostname, err := DomainOf(hostname)
	if err != nil {
		return err
	}
	link, err := d.link(instanceID)
	if err != nil {
		return err
	}
	if err := d.write(func(tx *sql.Tx) error {
		var priorOwner string
		err = tx.QueryRow(`SELECT owner FROM partner_sites WHERE id=?`, siteID).Scan(&priorOwner)
		hasPrior := err == nil
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if (link != nil && (link.OwnerID != owner || link.SiteID != siteID)) || (hasPrior && link == nil) {
			return errors.New("Directory link collision")
		}
		_, err = tx.Exec(`INSERT INTO instance_directory_links VALUES(?,?,?,?)
                ON CONFLICT(instance_id) DO UPDATE SET operation=excluded.operation`,
			instanceID, siteID, owner, operation)
		return err
	}); err != nil {
		return err
	}
	if err := d.Deployed(siteID, owner, hostname, d.countryFor(instanceID, hostname)); err != nil {
		return err
	}
	// Pilot nodes (nodeinstall/salehold.go) register LISTED but on
	// sale-hold (Kris 11-22: every real node shows); only nodes of the
	// smoke / e2e test accounts stay unlisted.
	return d.write(func(tx *sql.Tx) error {
		var n int
		if tx.QueryRow(`SELECT count(*) FROM node_sale_hold WHERE instance_id=? AND released_at=0`, instanceID).Scan(&n) != nil || n == 0 {
			return nil
		}
		var email string
		if tx.QueryRow(`SELECT COALESCE(email,'') FROM accounts WHERE id=?`, owner).Scan(&email) != nil || !TestAccountEmail(email) {
			return nil
		}
		_, err := tx.Exec(`UPDATE partner_sites SET enabled=0 WHERE id=?`, siteID)
		return err
	})
}

// registryCountry is the optional registry surface for the listing
// country stored at allocation (ows<hex> names carry no country).
type registryCountry interface {
	CountryOf(instanceID string) string
}

// countryFor is the preselected listing country: the registry's stored
// country when known, else the one in an n<cc><hex> name, else ZZ.
func (d *InstallerDirectory) countryFor(instanceID, hostname string) string {
	if rc, ok := d.Registry.(registryCountry); ok {
		code := strings.ToUpper(rc.CountryOf(instanceID))
		if _, known := Countries[code]; known {
			return code
		}
	}
	return HostnameCountry(hostname)
}

// MoveDomainStats moves the visit/like counters of a node that moved to
// its ows name (no-op when the new name already has counters).
func (d *Directory) MoveDomainStats(oldDomain, newDomain string) error {
	_, err := d.a.DB().Exec(`UPDATE directory_stats SET domain=? WHERE domain=?
    AND NOT EXISTS (SELECT 1 FROM directory_stats WHERE domain=?)`, newDomain, oldDomain, newDomain)
	return err
}

// Withdraw ports InstallerDirectory.withdraw.
func (d *InstallerDirectory) Withdraw(instanceID, operation string) error {
	link, err := d.link(instanceID)
	if err != nil {
		return err
	}
	if link != nil && link.Operation == operation {
		_, err := d.a.DB().Exec(`UPDATE partner_sites SET deployed=0 WHERE id=? AND owner=?`,
			link.SiteID, link.OwnerID)
		return err
	}
	return nil
}

// WithdrawCurrent ports InstallerDirectory.withdraw_current.
func (d *InstallerDirectory) WithdrawCurrent(instanceID, authenticatedOwner string) error {
	link, err := d.link(instanceID)
	if err != nil {
		return err
	}
	if link != nil && link.OwnerID == authenticatedOwner {
		_, err := d.a.DB().Exec(`UPDATE partner_sites SET deployed=0 WHERE id=? AND owner=?`,
			link.SiteID, authenticatedOwner)
		return err
	}
	return nil
}

// Public ports InstallerDirectory.public: managed rows stay listed
// only while the registry holds a live public entry for the hostname.
func (d *InstallerDirectory) Public() ([]SiteRow, error) {
	rows, err := d.public()
	if err != nil {
		return nil, err
	}
	managed := map[string]string{}
	// -15a: bound nodes without a live publication (offline, withdrawn)
	// stay listed; the card shows 离线 and nothing can be bought.
	boundSite := d.BoundSites()
	bound := map[string]bool{}
	links, err := d.a.DB().Query(`SELECT p.domain,l.instance_id,l.site_id FROM instance_directory_links l
                JOIN partner_sites p ON p.id=l.site_id AND p.owner=l.owner_id`)
	if err != nil {
		return nil, err
	}
	defer links.Close()
	for links.Next() {
		var domain, instanceID, site string
		if err := links.Scan(&domain, &instanceID, &site); err != nil {
			return nil, err
		}
		managed[domain] = instanceID
		if boundSite[site] != "" {
			bound[domain] = true
		}
	}
	if err := links.Err(); err != nil {
		return nil, err
	}
	out := make([]SiteRow, 0, len(rows))
	for _, row := range rows {
		instanceID, isManaged := managed[row.Domain]
		if !isManaged {
			out = append(out, row)
			continue
		}
		if !d.Enabled {
			continue
		}
		proof, err := d.Registry.PublicEntry(instanceID)
		if err != nil || proof == nil {
			if bound[row.Domain] {
				out = append(out, row)
			}
			continue
		}
		if hostname, _ := proof["hostname"].(string); hostname == row.Domain || bound[row.Domain] {
			out = append(out, row)
		}
	}
	return out, nil
}

// TestAccountEmail reports the smoke / e2e test accounts whose nodes never
// show on /network (smoke-<hex>@example.com, e2e-…@example.com).
func TestAccountEmail(e string) bool {
	e = strings.ToLower(strings.TrimSpace(e))
	return strings.HasSuffix(e, "@example.com") && (strings.HasPrefix(e, "smoke-") || strings.HasPrefix(e, "e2e-"))
}
