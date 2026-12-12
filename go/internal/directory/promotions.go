package directory

import (
	"context"
	"database/sql"
	"strings"
)

// Promotion metadata controls placement only. It never changes a node's owner,
// listing consent, entitlement, deployment or public-reachability proof.
// PromotionDisplayLease bounds a placement already open in a browser.
// Current authority is rechecked on each new page request.
const PromotionDisplayLease int64 = 60

const PromotionSchema = `
CREATE TABLE IF NOT EXISTS directory_promotions(
 domain TEXT PRIMARY KEY,owner_id TEXT NOT NULL,enabled INTEGER NOT NULL,
 ordinal INTEGER NOT NULL,starts_at INTEGER NOT NULL,ends_at INTEGER NOT NULL,
 revision INTEGER NOT NULL,updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS directory_promotion_audit(
 id TEXT PRIMARY KEY,domain TEXT NOT NULL,actor TEXT NOT NULL,revision INTEGER NOT NULL,
 action TEXT NOT NULL,created INTEGER NOT NULL,owner_id TEXT NOT NULL,
 enabled INTEGER NOT NULL,ordinal INTEGER NOT NULL,starts_at INTEGER NOT NULL,ends_at INTEGER NOT NULL,
 UNIQUE(domain,revision));
`

func initializePromotions(db *sql.DB) error {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	for _, statement := range strings.Split(PromotionSchema, ";") {
		if strings.TrimSpace(statement) != "" {
			if _, err = conn.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
	}
	if _, err = conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

// PromotionAllowed checks current listing state plus the canonical authority
// callback installed by InstallerDirectory. A plain directory cannot grant a
// promoted placement from a stored flag or heartbeat alone.
func (d *Directory) PromotionAllowed(domain, owner string) bool {
	if d == nil || d.promotionGate == nil || owner == "" {
		return false
	}
	return d.promotionAllowedAt(domain, owner, d.Liveness()[domain], d.a.Now())
}
func (d *Directory) promotionAllowedAt(domain, owner string, live NodeLive, now int64) bool {
	if d.promotionGate == nil || !d.a.AccountExists(owner) || !live.Online || live.LastSeen <= 0 || now < live.LastSeen || now-live.LastSeen > NodeOnlineWindow {
		return false
	}
	var currentOwner, country, city string
	var enabled, deployed int64
	if err := d.a.DB().QueryRow(`SELECT owner,country,city,enabled,deployed FROM partner_sites WHERE domain=?`, domain).Scan(&currentOwner, &country, &city, &enabled, &deployed); err != nil {
		return false
	}
	return currentOwner == owner && enabled == 1 && deployed == 1 && (country != "ZZ" || strings.TrimSpace(city) != "") && d.promotionGate(domain, owner, now)
}

// applyPromotions overlays explicit schedules on the existing editorial flag.
// An expired, disabled or owner-mismatched schedule never falls back to that
// old flag. Ordinary public rows remain available independently of promotion.
func (d *Directory) applyPromotions(sites []SiteRow) {
	type promotion struct {
		owner                        string
		enabled, ordinal, start, end int64
	}
	records := map[string]promotion{}
	rows, err := d.a.DB().Query(`SELECT domain,owner_id,enabled,ordinal,starts_at,ends_at FROM directory_promotions`)
	if err != nil {
		for i := range sites {
			sites[i].Featured = 0
		}
		return
	}
	for rows.Next() {
		var domain string
		var p promotion
		if err = rows.Scan(&domain, &p.owner, &p.enabled, &p.ordinal, &p.start, &p.end); err != nil {
			break
		}
		records[domain] = p
	}
	scanErr := rows.Err()
	rows.Close()
	if err != nil || scanErr != nil {
		for i := range sites {
			sites[i].Featured = 0
		}
		return
	}
	if len(records) == 0 {
		return
	}
	now, live := d.a.Now(), d.Liveness()
	for i := range sites {
		row := &sites[i]
		p, exists := records[row.Domain]
		if !exists {
			continue
		}
		row.Featured = 0
		row.Promoted = false
		row.PromotionOrdinal = 0
		row.PromotionEnds = 0
		row.PromotionValidFor = 0
		if p.enabled != 1 || p.start <= 0 || p.start > now || p.end <= now || p.end <= p.start || p.ordinal < 0 || !d.promotionAllowedAt(row.Domain, p.owner, live[row.Domain], now) {
			continue
		}
		row.Featured = 1
		row.Promoted = true
		row.PromotionOrdinal = p.ordinal
		row.PromotionEnds = p.end
		row.PromotionValidFor = p.end - now
		if row.PromotionValidFor > PromotionDisplayLease {
			row.PromotionValidFor = PromotionDisplayLease
		}
	}
}

// promotionAllowed is deliberately independent of Directory.Public, avoiding
// recursion while Public filters managed rows through the same registry.
func (d *InstallerDirectory) promotionAllowed(domain, owner string, now int64) bool {
	if d == nil || !d.Enabled || d.Registry == nil || d.promotionAuthority == nil {
		return false
	}
	var instance string
	err := d.a.DB().QueryRow(`SELECT l.instance_id FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id AND p.owner=l.owner_id WHERE p.domain=? AND p.owner=? AND l.owner_id=?`, domain, owner, owner).Scan(&instance)
	if err != nil || instance == "" || !d.promotionAuthority(instance, owner) {
		return false
	}
	snapshot := d.Registry.Authority(instance)
	if snapshot == nil || snapshot.Status != "active" || snapshot.EntitlementEnd <= now || snapshot.Binding.OwnerID != owner || snapshot.Binding.InstanceID != instance {
		return false
	}
	proof, err := d.Registry.PublicEntry(instance)
	if err != nil || proof == nil {
		return false
	}
	hostname, _ := proof["hostname"].(string)
	return hostname == domain
}

// SetPromotionAuthority pins the current registered-credential/consent gate at
// composition time. It must be installed before serving requests; nil denies
// promotion without changing ordinary directory compatibility.
func (d *InstallerDirectory) SetPromotionAuthority(check func(string, string) bool) {
	d.promotionAuthority = check
}
