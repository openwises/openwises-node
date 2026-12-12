package nodeconfig

// relays.go — relay legs (centre -15x, 2026-11-23; speed plan). A sharer
// node that declares the capability "relay_legs" gets, on EVERY exchange,
// the relays it should park idle legs on, each with a centre-signed leg
// ticket (go/internal/relay/ticket.go format, Ed25519, exp <= 2 h):
//
//	request  {…,"caps":[…,"relay_legs"]}
//	response {"rev":<n>,"config":…,
//	          "relays":[{"id":"r-de-1","url":"wss://relay-de.openwises.com:8443/leg","ticket":"<t>"}],
//	          "accepts":["relay_legs"]}
//
// At most MaxRelays entries, exactly those keys; an empty list turns the
// node's legs off. Agents <= 1.0.14 require the reply keys to be exactly
// {config, rev}: without "relay_legs" in the request caps nothing changes.
// The relays are top-level reply keys, never part of the config document,
// so they never touch the config fingerprint or revision.
//
// A node gets relays iff (default_all OR the node is in the pilot list)
// AND the node is not opted out AND its agent sent relay_legs. test_only
// relays go only to nodes owned by test accounts. Relays and settings are
// managed through the configuration-channel ops relays.* (RelayManager)
// or the customer-identity one-shot --relay-op; every change is audited.

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/relay"
)

// CapRelayLegs is the capability of a node agent that parks relay legs.
const CapRelayLegs = "relay_legs"

// MaxRelays caps the relays sent to one node.
const MaxRelays = 8

// RelayTicketTTL is the leg ticket lifetime (relay.MaxTicketTTL is 2 h;
// the margin absorbs relay clock skew). The same ticket is repeated on
// every exchange until less than RelayTicketReuse is left (legTicket).
const RelayTicketTTL = 90 * time.Minute

// RelayLegPath is appended to a relay's base URL for node legs.
const RelayLegPath = "/leg"

// RelayKeyFile is the private key file name in the customer runtime root.
const RelayKeyFile = "relay-ticket.key"

// RelaySchema is the additive DDL (customer plane, with Schema).
var RelaySchema = []string{
	`CREATE TABLE IF NOT EXISTS relays(id TEXT PRIMARY KEY,url TEXT NOT NULL,region TEXT NOT NULL,state TEXT NOT NULL,test_only INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS relay_settings(scope TEXT NOT NULL,name TEXT NOT NULL,value INTEGER NOT NULL,actor TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(scope,name))`,
}

// relay_settings rows: scope "global" + default_all, or scope <instance
// id> + relay_enabled (pilot) / relay_opt_out.
const (
	relayScopeGlobal  = "global"
	relayDefaultAll   = "default_all"
	relayEnabled      = "relay_enabled"
	relayOptOut       = "relay_opt_out"
	relayStateActive  = "active"
	relayStateOff     = "disabled"
	relayTestSuffix   = "@example.com"
	relayMaxKeyLength = 512
)

var (
	relayIDRe     = regexp.MustCompile(`^r-[a-z0-9-]{1,30}$`)
	relayRegionRe = regexp.MustCompile(`^[A-Z]{2}$`)
	relayHostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	relayNodeRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// RelayInfo is one relay row.
type RelayInfo struct {
	ID, URL, Region, State string
	TestOnly               bool
	Created, Updated       int64
}

// ValidRelayURL accepts only wss://<host>[:<port>] (no path, query,
// fragment or user info); it returns the canonical form.
func ValidRelayURL(raw string) (string, bool) {
	if len(raw) > 200 || strings.ContainsAny(raw, " \t\r\n\\") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		(u.Path != "" && u.Path != "/") || u.Opaque != "" || u.RawPath != "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if !relayHostRe.MatchString(host) {
		return "", false
	}
	if p := u.Port(); p != "" {
		if len(p) > 5 || p[0] == '0' || strings.Trim(p, "0123456789") != "" || atoiOK(p) > 65535 {
			return "", false
		}
		return "wss://" + host + ":" + p, true
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	return "wss://" + host, true
}

func atoiOK(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// relayQ runs one query and returns the named columns of each row.
type relayQ func(cols []string, q string, args ...any) ([][]any, error)

func connQ(c ChannelConn) relayQ {
	return func(cols []string, q string, args ...any) ([][]any, error) {
		rows, err := c.Query(q, args...)
		if err != nil {
			return nil, err
		}
		out := make([][]any, 0, len(rows))
		for _, r := range rows {
			v := make([]any, len(cols))
			for i, col := range cols {
				v[i] = r.Any(col)
			}
			out = append(out, v)
		}
		return out, nil
	}
}

func dbQ(db *sql.DB) relayQ {
	return func(cols []string, q string, args ...any) ([][]any, error) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out [][]any
		for rows.Next() {
			v := make([]any, len(cols))
			ptr := make([]any, len(cols))
			for i := range v {
				ptr[i] = &v[i]
			}
			if err := rows.Scan(ptr...); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, rows.Err()
	}
}

func anyStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

func anyInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	case []byte:
		return int64(atoiOK(string(x)))
	case string:
		if x != "" && strings.Trim(x, "0123456789") == "" {
			return int64(atoiOK(x))
		}
	}
	return 0
}

// relayEligible applies the settings part of the assignment rule.
func relayEligible(q relayQ, instanceID string) (bool, error) {
	rows, err := q([]string{"scope", "name", "value"}, `SELECT scope,name,value FROM relay_settings WHERE scope=? OR scope=?`, relayScopeGlobal, instanceID)
	if err != nil {
		if missingTable(err) {
			return false, nil
		}
		return false, err
	}
	var all, on, out bool
	for _, r := range rows {
		scope, name, v := anyStr(r[0]), anyStr(r[1]), anyInt(r[2]) != 0
		switch {
		case scope == relayScopeGlobal && name == relayDefaultAll:
			all = v
		case scope == instanceID && name == relayEnabled:
			on = v
		case scope == instanceID && name == relayOptOut:
			out = v
		}
	}
	return (all || on) && !out, nil
}

// relayOwnerIsTest reports whether the node's owner is a test account
// (the directory.TestAccountEmail rule; nodeconfig cannot import directory).
func relayOwnerIsTest(q relayQ, instanceID string) (bool, error) {
	rows, err := q([]string{"email"}, `SELECT COALESCE(a.email,'') AS email FROM license_authority_bindings b JOIN accounts a ON a.id=b.owner_id WHERE b.instance_id=?`, instanceID)
	if err != nil {
		if missingTable(err) {
			return false, nil
		}
		return false, err
	}
	for _, r := range rows {
		e := strings.ToLower(strings.TrimSpace(anyStr(r[0])))
		if strings.HasSuffix(e, relayTestSuffix) && (strings.HasPrefix(e, "smoke-") || strings.HasPrefix(e, "e2e-")) {
			return true, nil
		}
	}
	return false, nil
}

// relaysFor lists the active relays a node may use (empty when it is not
// eligible by settings), at most MaxRelays, ordered by id.
//
// -15s: a per-node override comes first: "never" gives no relays, "force"
// gives exactly that relay while it is active (any test_only flag and the
// pilot/default settings aside), "auto" (no row) applies the rule above.
func relaysFor(q relayQ, instanceID string) ([]RelayInfo, error) {
	mode, forced, err := relayOverride(q, instanceID)
	if err != nil {
		return nil, err
	}
	switch mode {
	case relayModeNever:
		return []RelayInfo{}, nil
	case relayModeForce:
		rows, err := q([]string{"id", "url", "region"}, `SELECT id,url,region FROM relays WHERE id=? AND state=?`, forced, relayStateActive)
		if err != nil {
			return nil, err
		}
		out := []RelayInfo{}
		for _, r := range rows {
			out = append(out, RelayInfo{ID: anyStr(r[0]), URL: anyStr(r[1]), Region: anyStr(r[2]), State: relayStateActive})
		}
		return out, nil
	}
	ok, err := relayEligible(q, instanceID)
	if err != nil || !ok {
		return nil, err
	}
	test, err := relayOwnerIsTest(q, instanceID)
	if err != nil {
		return nil, err
	}
	maxTest := 0
	if test {
		maxTest = 1
	}
	rows, err := q([]string{"id", "url", "region"}, `SELECT id,url,region FROM relays WHERE state=? AND test_only<=? ORDER BY id LIMIT 8`, relayStateActive, maxTest)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	out := []RelayInfo{}
	for _, r := range rows {
		if len(out) == MaxRelays {
			break
		}
		out = append(out, RelayInfo{ID: anyStr(r[0]), URL: anyStr(r[1]), Region: anyStr(r[2]), State: relayStateActive})
	}
	return out, nil
}

// relayLegs is the reply value "relays" for a node that sent relay_legs.
func (s *Service) relayLegs(c ChannelConn, instanceID string, now int64) ([]any, error) {
	out := []any{}
	list, err := relaysFor(connQ(c), instanceID)
	if err != nil || len(list) == 0 {
		return out, err
	}
	priv, err := s.RelayKey()
	if err != nil {
		// No signing key = no legs (never a failed exchange).
		return out, nil
	}
	for _, r := range list {
		out = append(out, map[string]any{
			"id": r.ID, "url": r.URL + RelayLegPath,
			"ticket": legTicket(priv, instanceID, r.ID, now),
		})
	}
	return out, nil
}

// RelayTicketReuse is the remaining lifetime below which a fresh leg
// ticket is minted (-15a): until then every exchange repeats the same
// ticket, so the node's legs keep the ticket they dialled with.
const RelayTicketReuse = 30 * time.Minute

type legTicketKey struct {
	pub         string
	node, relay string
}

type legTicketVal struct {
	ticket string
	exp    int64
}

var legTicketMu sync.Mutex
var legTickets = map[legTicketKey]legTicketVal{}

// legTicket returns the node's current ticket for relay r, minting a new
// one (exp now+RelayTicketTTL) when none is cached or the cached one has
// less than RelayTicketReuse left (or was issued for a later clock).
// Tickets of removed relays or nodes simply age out of the map.
func legTicket(priv ed25519.PrivateKey, node, relayID string, now int64) string {
	k := legTicketKey{string(priv.Public().(ed25519.PublicKey)), node, relayID}
	legTicketMu.Lock()
	defer legTicketMu.Unlock()
	ttl := int64(RelayTicketTTL / time.Second)
	if v, ok := legTickets[k]; ok && v.exp-now >= int64(RelayTicketReuse/time.Second) && v.exp-now <= ttl {
		return v.ticket
	}
	if len(legTickets) > 50000 {
		for key, v := range legTickets {
			if v.exp <= now {
				delete(legTickets, key)
			}
		}
	}
	exp := now + ttl
	t := relay.SignEd25519(priv, relay.Ticket{Node: node, Relay: relayID, Exp: exp})
	legTickets[k] = legTicketVal{t, exp}
	return t
}

// NodeRelays is the Desktop view of a node's relays: listed when the node
// is eligible by settings and has reported relay_legs at least once
// (node_caps), independent of the current request.
func (s *Service) NodeRelays(instanceID string) ([]RelayInfo, error) {
	var caps string
	err := s.DB.QueryRow(`SELECT caps FROM node_caps WHERE instance_id=?`, instanceID).Scan(&caps)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return []RelayInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !hasCap(strings.Split(caps, ","), CapRelayLegs) {
		return []RelayInfo{}, nil
	}
	list, err := relaysFor(dbQ(s.DB), instanceID)
	if list == nil && err == nil {
		list = []RelayInfo{}
	}
	return list, err
}

// --- signing key ---

var relayKeyMu sync.Mutex
var relayKeyCache = map[string]ed25519.PrivateKey{}

// ErrRelayKey is returned when the relay ticket key is not configured or
// its file is unusable.
var ErrRelayKey = errors.New("nodeconfig: relay ticket key unavailable")

// RelayKey loads the relay ticket signing key from RelayKeyPath, creating
// it (0600, base64 of the 32-byte Ed25519 seed) on first use. The key is
// never logged or returned over any channel; only RelayPublicKey is.
func (s *Service) RelayKey() (ed25519.PrivateKey, error) {
	if s == nil || s.RelayKeyPath == "" {
		return nil, ErrRelayKey
	}
	relayKeyMu.Lock()
	defer relayKeyMu.Unlock()
	if k, ok := relayKeyCache[s.RelayKeyPath]; ok {
		return k, nil
	}
	k, err := loadOrCreateRelayKey(s.RelayKeyPath)
	if err != nil {
		return nil, err
	}
	relayKeyCache[s.RelayKeyPath] = k
	return k, nil
}

// RelayPublicKey is the base64 (standard) Ed25519 public key that relays
// load as -centre-pub.
func (s *Service) RelayPublicKey() (string, error) {
	k, err := s.RelayKey()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)), nil
}

func loadOrCreateRelayKey(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := createRelayKey(path); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, ErrRelayKey
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > relayMaxKeyLength {
		return nil, ErrRelayKey
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrRelayKey
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrRelayKey
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// createRelayKey writes a fresh seed to a temporary 0600 file and links it
// into place, so a concurrent reader never sees a partial file and a
// concurrent creator keeps the first key. When run as root (operator
// one-shot) the file goes to the owner of the runtime directory.
func createRelayKey(path string) error {
	dir := filepath.Dir(path)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".relay-ticket-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(base64.StdEncoding.EncodeToString(seed) + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := chownToDirOwner(name, dir); err != nil {
		return err
	}
	if err := os.Link(name, path); err != nil && !os.IsExist(err) {
		return err
	}
	return nil
}
