package seatcheckout

import (
	"context"
	"database/sql"
	"sort"
	"strings"

	"openwises/platform/internal/directory"
)

// ManualNode is one node a manual seat can be assigned on: an owned,
// active, unexpired binding.
type ManualNode struct {
	InstanceID, Hostname, City, Country, OwnerEmail string
}

// ManualNodeLimit caps the list on the manual-seat page (the paged list
// for thousands of nodes replaces this later).
const ManualNodeLimit = 500

// ManualNodes lists the nodes a manual seat can be assigned on (owner !=
// "": only that owner's), sorted by country, city, hostname.
func (s *Service) ManualNodes(owner string) ([]ManualNode, error) {
	var out []ManualNode
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		out, err = manualNodes(context.Background(), c, owner, s.Now())
		return err
	})
	return out, err
}

func manualNodes(ctx context.Context, c *sql.Conn, owner string, now int64) ([]ManualNode, error) {
	where, args := `b.owner_id<>'' AND b.status='active' AND b.entitlement_end>?`, []any{now}
	if owner != "" {
		where += ` AND b.owner_id=?`
		args = append(args, owner)
	}
	full := `SELECT b.instance_id,COALESCE(d.hostname,''),COALESCE(p.city,''),COALESCE(p.country,''),COALESCE(a.email,'')
FROM license_authority_bindings b LEFT JOIN instance_connector_delivery d ON d.instance_id=b.instance_id
LEFT JOIN partner_sites p ON p.domain=d.hostname LEFT JOIN accounts a ON a.id=b.owner_id WHERE ` + where + ` LIMIT ?`
	rows, err := c.QueryContext(ctx, full, append(args, ManualNodeLimit)...)
	if err != nil {
		// A store without the hostname / directory tables still lists ids.
		rows, err = c.QueryContext(ctx, `SELECT b.instance_id,'','','','' FROM license_authority_bindings b WHERE `+where+` LIMIT ?`, append(args, ManualNodeLimit)...)
		if err != nil {
			return nil, err
		}
	}
	defer rows.Close()
	var out []ManualNode
	for rows.Next() {
		var n ManualNode
		if err := rows.Scan(&n.InstanceID, &n.Hostname, &n.City, &n.Country, &n.OwnerEmail); err != nil {
			return nil, err
		}
		n.Country = strings.ToUpper(strings.TrimSpace(n.Country))
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Country != out[j].Country {
			return out[i].Country < out[j].Country
		}
		if out[i].City != out[j].City {
			return out[i].City < out[j].City
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out, nil
}

// bareNodeLabel turns "ows…" (a node label without its domain) into the
// full public hostname.
func bareNodeLabel(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if strings.HasPrefix(v, "ows") && !strings.Contains(v, ".") && hostnameRe.MatchString(v+".openwises.com") {
		return v + ".openwises.com"
	}
	return v
}

// MatchManualNodes returns the nodes q names: an instance id, a hostname
// or bare "ows…" label (exact), else a city or country/region (code or
// zh/en name). "" matches every node.
func MatchManualNodes(nodes []ManualNode, q string) []ManualNode {
	q = strings.TrimSpace(q)
	if q == "" {
		return nodes
	}
	low := strings.ToLower(q)
	host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(low, "https://"), "http://"), "/")
	host = bareNodeLabel(host)
	for _, n := range nodes {
		if n.InstanceID == q || (n.Hostname != "" && strings.EqualFold(n.Hostname, host)) {
			return []ManualNode{n}
		}
	}
	var out []ManualNode
	for _, n := range nodes {
		city := strings.ToLower(n.City)
		info := directory.CountryInfoOf(n.Country)
		if (city != "" && (city == low || strings.Contains(city, low))) ||
			(n.Country != "" && strings.EqualFold(n.Country, q)) ||
			(info.Zh != "" && info.Zh == q) || (info.En != "" && strings.EqualFold(info.En, q)) ||
			(n.OwnerEmail != "" && strings.EqualFold(n.OwnerEmail, q)) {
			out = append(out, n)
		}
	}
	return out
}

// ManualPlace is the display place of a node for the manual-seat list.
type ManualPlace struct{ Hostname, City, CityEn, Country string }

// ManualPlaces looks up hostname, city and country of the given nodes
// (best effort: a node without a hostname or listing gets what exists).
func (s *Service) ManualPlaces(ids []string) map[string]ManualPlace {
	out := map[string]ManualPlace{}
	for _, id := range ids {
		if _, done := out[id]; done || id == "" {
			continue
		}
		var p ManualPlace
		_ = s.Run(false, func(c *sql.Conn) error {
			ctx := context.Background()
			if c.QueryRowContext(ctx, `SELECT hostname FROM instance_connector_delivery WHERE instance_id=?`, id).Scan(&p.Hostname) != nil {
				return nil
			}
			return nil
		})
		if p.Hostname != "" {
			_ = s.Run(false, func(c *sql.Conn) error {
				_ = c.QueryRowContext(context.Background(), `SELECT COALESCE(city,''),COALESCE(country,'') FROM partner_sites WHERE domain=?`, p.Hostname).Scan(&p.City, &p.Country)
				return nil
			})
			p.CityEn = s.cityEn(p.Hostname)
		}
		p.Country = strings.ToUpper(strings.TrimSpace(p.Country))
		out[id] = p
	}
	return out
}

// cityEn is the English city of a listed node ("" when none or no column).
func (s *Service) cityEn(hostname string) string {
	var v string
	if hostname == "" {
		return v
	}
	_ = s.Run(false, func(c *sql.Conn) error {
		_ = c.QueryRowContext(context.Background(), `SELECT COALESCE(city_en,'') FROM partner_sites WHERE domain=?`, hostname).Scan(&v)
		return nil
	})
	return strings.TrimSpace(v)
}

// ManualActorEmail is the e-mail of an "owner:<uid>" actor ("" otherwise).
func (s *Service) ManualActorEmail(actor string) string {
	uid, ok := strings.CutPrefix(actor, "owner:")
	if !ok || uid == "" {
		return ""
	}
	var email string
	_ = s.Run(false, func(c *sql.Conn) error {
		_ = c.QueryRowContext(context.Background(), `SELECT email FROM accounts WHERE id=?`, uid).Scan(&email)
		return nil
	})
	return email
}
