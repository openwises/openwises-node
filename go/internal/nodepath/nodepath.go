// Package nodepath is the public address of a node on the centre (-15x,
// Kris 2026-11-23): openwises.com/n/<number>-<location-slug>, e.g.
// /n/3-hanoi. The number (node_numbers) is authoritative; the slug is
// cosmetic and a wrong or missing one is answered with a 301 to the
// canonical path. Buyers and the public never see a node's origin host
// (ows….openwises.com) or its instance id: every public and buyer link
// goes through these centre paths, and the few places that must reach
// the node itself (sign-in, latency probe, Desktop deep link) redirect
// from a centre path at click time.
package nodepath

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"openwises/platform/internal/nodeconfig"
)

// Prefix is the route prefix of every node path.
const Prefix = "/n/"

// Sub-paths under /n/<no>[-slug].
const (
	BuySegment     = "buy"     // /n/3-hanoi/buy/<offer>  checkout
	ManageSegment  = "manage"  // /n/3/manage             owner SSO → node owner page
	OpenSegment    = "open"    // /n/3/open[?to=billing]  buyer → node sign-in
	ProbeSegment   = "probe"   // /n/3/probe[?p=healthz]  browser latency probe target
	DesktopSegment = "desktop" // /n/3/desktop            Desktop deep link
)

// maxSlug bounds the cosmetic part.
const maxSlug = 40

// fold maps letters NFD does not decompose to ASCII.
var fold = map[rune]string{
	'đ': "d", 'Đ': "d", 'ð': "d", 'ß': "ss", 'ø': "o", 'Ø': "o", 'æ': "ae", 'Æ': "ae",
	'œ': "oe", 'Œ': "oe", 'ł': "l", 'Ł': "l", 'þ': "th", 'Þ': "th", 'ı': "i",
}

// Slug is the location slug of a node: the English city, else the city,
// ASCII-folded ("Hà Nội" → "ha-noi"), lower case, words joined by
// hyphens; "" when nothing ASCII is left (a Chinese-only city name),
// then the lower-case country code unless it is unset / ZZ / XX.
func Slug(cityEn, city, country string) string {
	for _, src := range []string{cityEn, city} {
		if s := slugify(src); s != "" {
			return s
		}
	}
	c := strings.ToLower(strings.TrimSpace(country))
	if len(c) == 2 && c != "zz" && c != "xx" && c[0] >= 'a' && c[0] <= 'z' && c[1] >= 'a' && c[1] <= 'z' {
		return c
	}
	return ""
}

func slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range norm.NFD.String(strings.TrimSpace(s)) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if f, ok := fold[r]; ok {
			b.WriteString(f)
			dash = false
			continue
		}
		r = unicode.ToLower(r)
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case b.Len() > 0 && !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > maxSlug {
		out = strings.TrimRight(out[:maxSlug], "-")
	}
	return out
}

// Path is the canonical node path: "/n/3-hanoi", or "/n/3" without a slug
// ("" for no number).
func Path(no int64, slug string) string {
	if no <= 0 {
		return ""
	}
	p := Prefix + strconv.FormatInt(no, 10)
	if slug != "" {
		p += "-" + slug
	}
	return p
}

// Short is "/n/3": the slug-less form the action sub-paths use.
func Short(no int64) string { return Path(no, "") }

// BuyPath is the checkout of offer on node no.
func BuyPath(no int64, slug string, offer int64) string {
	if no <= 0 {
		return ""
	}
	return Path(no, slug) + "/" + BuySegment + "/" + strconv.FormatInt(offer, 10)
}

// ProbePath is the latency-probe redirect of node no.
func ProbePath(no int64) string {
	if no <= 0 {
		return ""
	}
	return Short(no) + "/" + ProbeSegment
}

// Parsed is a request path under Prefix.
type Parsed struct {
	No   int64
	Slug string // as requested ("" when none)
	// Rest is the sub-path after the node part: "" or e.g. "/buy/8".
	Rest string
}

// Parse splits "/n/3-hanoi/buy/8" (ok false for anything else).
func Parse(path string) (Parsed, bool) {
	if !strings.HasPrefix(path, Prefix) {
		return Parsed{}, false
	}
	head, rest := strings.TrimPrefix(path, Prefix), ""
	if i := strings.IndexByte(head, '/'); i >= 0 {
		head, rest = head[:i], head[i:]
	}
	num, slug := head, ""
	if i := strings.IndexByte(head, '-'); i >= 0 {
		num, slug = head[:i], head[i+1:]
	}
	if num == "" || len(num) > 9 || strings.TrimLeft(num, "0123456789") != "" || num[0] == '0' {
		return Parsed{}, false
	}
	no, err := strconv.ParseInt(num, 10, 64)
	if err != nil || no <= 0 || len(slug) > 2*maxSlug {
		return Parsed{}, false
	}
	if rest == "/" {
		rest = ""
	}
	return Parsed{No: no, Slug: slug, Rest: rest}, true
}

// Ref is one node as the centre addresses it.
type Ref struct {
	No       int64
	Slug     string
	Instance string // internal only: never rendered to buyers / the public
	Domain   string // internal only: the listing's domain ("" when unknown)
	Host     string // internal only: the node's current origin host (connector hostname, else Domain)
	Country  string
	City     string
	CityEn   string
}

// Path is the canonical public path of r.
func (r Ref) Path() string { return Path(r.No, r.Slug) }

// Querier is the read surface (a *sql.DB, *sql.Tx or *sql.Conn).
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// PlaceHint is the provisional location of an unlocated node (its time
// zone hint); the directory package sets it so slugs match the place the
// cards show. nil: no hint.
var PlaceHint func(ctx context.Context, q Querier, instanceID string) (country, city, cityEn string, ok bool)

// ErrNotFound: no such node.
var ErrNotFound = errors.New("nodepath: node not found")

// ByNo resolves a node number.
func ByNo(ctx context.Context, q Querier, no int64) (Ref, error) {
	if no <= 0 {
		return Ref{}, ErrNotFound
	}
	var id string
	if err := q.QueryRowContext(ctx, `SELECT instance_id FROM node_numbers WHERE node_no=?`, no).Scan(&id); err != nil {
		return Ref{}, notFound(err)
	}
	r := Ref{No: no, Instance: id}
	fill(ctx, q, &r)
	return r, nil
}

// ByInstance resolves an instance id. A node without a number yet gets
// one when q can write (nodeconfig.NodeNumber), as the checkout does.
func ByInstance(ctx context.Context, q Querier, instanceID string, now int64) (Ref, error) {
	instanceID = strings.TrimSpace(instanceID)
	if instanceID == "" {
		return Ref{}, ErrNotFound
	}
	r := Ref{Instance: instanceID}
	if w, ok := q.(nodeconfig.NodeNumberStore); ok && known(ctx, q, instanceID) {
		n, err := nodeconfig.NodeNumber(ctx, w, instanceID, now)
		if err != nil {
			return Ref{}, err
		}
		r.No = n
	} else if err := q.QueryRowContext(ctx, `SELECT node_no FROM node_numbers WHERE instance_id=?`, instanceID).Scan(&r.No); err != nil {
		return Ref{}, notFound(err)
	}
	fill(ctx, q, &r)
	return r, nil
}

// ReadOnly hides a store's ExecContext so ByInstance never assigns a
// number (read transactions).
func ReadOnly(q Querier) Querier { return readOnly{q} }

type readOnly struct{ q Querier }

func (r readOnly) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return r.q.QueryRowContext(ctx, query, args...)
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ByDomain resolves a node origin host (old /network/node/<host> links).
func ByDomain(ctx context.Context, q Querier, host string, now int64) (Ref, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return Ref{}, ErrNotFound
	}
	var id string
	err := q.QueryRowContext(ctx, `SELECT l.instance_id FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id WHERE lower(p.domain)=? ORDER BY l.instance_id LIMIT 1`, host).Scan(&id)
	if err != nil {
		if err2 := q.QueryRowContext(ctx, `SELECT instance_id FROM instance_connector_delivery WHERE lower(hostname)=? LIMIT 1`, host).Scan(&id); err2 != nil {
			return Ref{}, notFound(err2)
		}
	}
	return ByInstance(ctx, q, id, now)
}

// known reports whether instanceID is a node the centre knows (so an
// unknown id from a query string never takes a number).
func known(ctx context.Context, q Querier, id string) bool {
	var one int
	for _, s := range []string{
		`SELECT 1 FROM node_numbers WHERE instance_id=?`,
		`SELECT 1 FROM instance_directory_links WHERE instance_id=? LIMIT 1`,
		`SELECT 1 FROM instance_connector_delivery WHERE instance_id=? LIMIT 1`,
		`SELECT 1 FROM instance_public_offers WHERE instance_id=? LIMIT 1`,
		`SELECT 1 FROM license_authority_bindings WHERE instance_id=? LIMIT 1`,
	} {
		if q.QueryRowContext(ctx, s, id).Scan(&one) == nil {
			return true
		}
	}
	return false
}

// fill sets the host and the location (listing row, else the connector
// hostname and the time zone hint) and the slug.
func fill(ctx context.Context, q Querier, r *Ref) {
	var dom, country, city, cityEn string
	if q.QueryRowContext(ctx, `SELECT p.domain,p.country,p.city,p.city_en FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id WHERE l.instance_id=? ORDER BY p.enabled DESC,p.id LIMIT 1`, r.Instance).Scan(&dom, &country, &city, &cityEn) != nil {
		dom, country, city, cityEn = "", "", "", ""
	}
	var h sql.NullString
	if q.QueryRowContext(ctx, `SELECT hostname FROM instance_connector_delivery WHERE instance_id=? LIMIT 1`, r.Instance).Scan(&h) == nil {
		r.Host = strings.ToLower(strings.TrimSpace(h.String))
	}
	if dom == "" {
		dom = r.Host
	}
	if unlocated(country, city) && PlaceHint != nil {
		if c, z, e, ok := PlaceHint(ctx, q, r.Instance); ok {
			country, city, cityEn = c, z, e
		}
	}
	r.Domain = strings.ToLower(strings.TrimSpace(dom))
	if !hostRe.MatchString(r.Host) {
		r.Host = r.Domain
	}
	r.Country, r.City, r.CityEn = country, strings.TrimSpace(city), strings.TrimSpace(cityEn)
	r.Slug = Slug(r.CityEn, r.City, r.Country)
}

func unlocated(country, city string) bool {
	c := strings.ToUpper(strings.TrimSpace(country))
	return (c == "" || c == "ZZ" || c == "XX") && strings.TrimSpace(city) == ""
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "no such table") || strings.Contains(s, "does not exist") {
		return ErrNotFound
	}
	return err
}
