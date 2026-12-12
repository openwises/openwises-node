// Package freebenefit keeps OpenWises free benefits to one per device
// (owner 2026-11-11: "no limit on registrations, the limit is per
// device", modelled on the dash.wises.me sign-up gift).
//
// Any number of accounts may register. A free benefit (today: the Free
// tier's node slot) is granted once per device: the first account that
// uses it on a device holds it, and a later account seen on the same
// device still works normally but does not get that benefit; it sees
// one plain line saying why (the Annual tier is always available) and
// the case is listed on the admin review page, where an administrator
// may grant it anyway (override) or confirm the refusal.
//
// Device keys (all stored hashed, never raw):
//   - "b:" browser fingerprint: SHA-256 computed in the browser
//     (assets/device.js) from user agent, language, CPU cores, memory,
//     screen, time zone, touch points and a canvas rendering, the same
//     traits dash.wises.me uses; recorded at registration and again
//     whenever the account opens the node install page.
//   - "m:" node machine: SHA-256 of /etc/machine-id plus the DMI
//     product UUID, sent by the node installer with the install code.
//     A machine holds the free node slot for one account only.
//   - "e:" normalized e-mail (case, gmail dots, "+tag"), so the same
//     mailbox under a second spelling is the same holder.
//
// As on dash.wises.me, the IP address never decides anything (shared
// NAT, offices and VPNs put many honest people behind one address): it
// is kept hashed with the country for the reviewer only. A browser that
// sends no fingerprint is not penalised. Disposable e-mail domains get
// no free benefit (review/override possible).
//
// Retention: signup records, device keys and decided reviews are
// deleted 180 days after they were last seen (Retention). A claim stays
// alive while the holder's Free tier node is bound and heartbeating
// (RefreshLive) and is deleted 180 days after the node stopped.
package freebenefit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// BenefitFreeNode is the Free tier's node slot.
const BenefitFreeNode = "free_node"

// Retention is how long fingerprint data is kept after it was last seen.
const Retention int64 = 180 * 86400

// DeviceCookie carries the browser fingerprint from device.js to the
// next POST under /account (1 hour, not HttpOnly: device.js sets it).
const DeviceCookie = "openwises_device"

// Decision reasons.
const (
	ReasonDevice     = "device_used"
	ReasonMachine    = "machine_used"
	ReasonEmail      = "email_used"
	ReasonDisposable = "disposable_email"
	ReasonDenied     = "denied"
)

// Review states.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
)

// Schema is applied with the portal core tables (customer accounts).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS signup_devices(uid TEXT PRIMARY KEY,created INTEGER NOT NULL,device_key TEXT NOT NULL,
 ip_hash TEXT NOT NULL,country TEXT NOT NULL,ua_hash TEXT NOT NULL,lang TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS account_device_keys(uid TEXT NOT NULL,key TEXT NOT NULL,first_seen INTEGER NOT NULL,
 last_seen INTEGER NOT NULL,PRIMARY KEY(uid,key))`,
	`CREATE INDEX IF NOT EXISTS account_device_keys_key ON account_device_keys(key)`,
	`CREATE TABLE IF NOT EXISTS free_benefit_claims(benefit TEXT NOT NULL,key TEXT NOT NULL,uid TEXT NOT NULL,
 created INTEGER NOT NULL,seen INTEGER NOT NULL,PRIMARY KEY(benefit,key))`,
	`CREATE TABLE IF NOT EXISTS free_benefit_reviews(uid TEXT NOT NULL,benefit TEXT NOT NULL,reason TEXT NOT NULL,
 other_uid TEXT NOT NULL,created INTEGER NOT NULL,state TEXT NOT NULL,decided_at INTEGER NOT NULL DEFAULT 0,
 decided_by TEXT NOT NULL DEFAULT '',PRIMARY KEY(uid,benefit))`,
}

// Querier is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func hashed(prefix, domain, value string) string {
	sum := sha256.Sum256([]byte("openwises-" + domain + ":" + value))
	return prefix + hex.EncodeToString(sum[:20])
}

// BrowserKey is the stored key of a browser fingerprint (64 lowercase
// hex from device.js); "" when absent or malformed.
func BrowserKey(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if !hex64.MatchString(fp) {
		return ""
	}
	return hashed("b:", "browser", fp)
}

// MachineKey is the stored key of a node machine hash (64 lowercase hex
// from the installer); "" when absent or malformed.
func MachineKey(h string) string {
	if !hex64.MatchString(h) {
		return ""
	}
	return hashed("m:", "machine", h)
}

// NormalizeEmail folds the spellings of one mailbox: lower case, a
// "+tag" dropped, and for Gmail the dots dropped and googlemail.com
// folded into gmail.com. "" when the address has no "@".
func NormalizeEmail(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at == len(addr)-1 {
		return ""
	}
	local, domain := addr[:at], strings.TrimSuffix(addr[at+1:], ".")
	if i := strings.IndexByte(local, '+'); i > 0 {
		local = local[:i]
	}
	if domain == "googlemail.com" {
		domain = "gmail.com"
	}
	if domain == "gmail.com" {
		local = strings.ReplaceAll(local, ".", "")
	}
	if local == "" {
		return ""
	}
	return local + "@" + domain
}

// EmailKey is the stored key of an address ("" when unusable).
func EmailKey(addr string) string {
	n := NormalizeEmail(addr)
	if n == "" {
		return ""
	}
	return hashed("e:", "email", n)
}

//go:embed disposable_domains.txt
var disposableRaw string

var disposable = func() map[string]struct{} {
	set := map[string]struct{}{}
	for _, line := range strings.Split(disposableRaw, "\n") {
		if d := strings.ToLower(strings.TrimSpace(line)); d != "" && !strings.HasPrefix(d, "#") {
			set[d] = struct{}{}
		}
	}
	return set
}()

// mailboxProviders are never treated as disposable, whatever the feed
// says (a wrong entry would silently refuse real customers).
var mailboxProviders = map[string]bool{
	"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true,
	"yahoo.com": true, "icloud.com": true, "me.com": true, "qq.com": true, "163.com": true, "126.com": true,
	"foxmail.com": true, "proton.me": true, "protonmail.com": true, "gmx.de": true, "mail.ru": true, "naver.com": true,
}

// IsDisposable reports a throwaway-mail domain (suffix match).
func IsDisposable(addr string) bool {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return false
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(addr[at+1:])), ".")
	if domain == "" || mailboxProviders[domain] {
		return false
	}
	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		if _, ok := disposable[strings.Join(labels[i:], ".")]; ok {
			return true
		}
	}
	return false
}

// Signals is what the registration request tells about the device.
type Signals struct {
	Device  string // browser fingerprint (64 hex) or ""
	IP      string // trusted client address
	Country string // CF-IPCountry
	UA      string
	Lang    string // Accept-Language
}

var countryRe = regexp.MustCompile(`^[A-Z]{2}$`)

// RecordSignup stores the registration record of a new account and its
// browser device key. Called in the account-creation transaction.
func RecordSignup(ctx context.Context, q Querier, uid string, s Signals, now int64) error {
	if err := Purge(ctx, q, now); err != nil {
		return err
	}
	key := BrowserKey(s.Device)
	ipHash, uaHash := "", ""
	if ip := strings.TrimSpace(s.IP); ip != "" {
		ipHash = hashed("", "ip", ip)
	}
	if ua := strings.TrimSpace(s.UA); ua != "" {
		uaHash = hashed("", "ua", ua)
	}
	country := strings.ToUpper(strings.TrimSpace(s.Country))
	if !countryRe.MatchString(country) {
		country = ""
	}
	lang := strings.TrimSpace(s.Lang)
	if len(lang) > 64 {
		lang = lang[:64]
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO signup_devices(uid,created,device_key,ip_hash,country,ua_hash,lang) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(uid) DO NOTHING`, uid, now, key, ipHash, country, uaHash, lang); err != nil {
		return err
	}
	return NoteKey(ctx, q, uid, key, now)
}

// NoteKey remembers that the account was seen with a device key ("" is
// ignored).
func NoteKey(ctx context.Context, q Querier, uid, key string, now int64) error {
	if key == "" || uid == "" {
		return nil
	}
	_, err := q.ExecContext(ctx, `INSERT INTO account_device_keys(uid,key,first_seen,last_seen) VALUES(?,?,?,?)
 ON CONFLICT(uid,key) DO UPDATE SET last_seen=excluded.last_seen`, uid, key, now, now)
	return err
}

// HasSignup reports whether uid has a signup record.
func HasSignup(ctx context.Context, q Querier, uid string) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM signup_devices WHERE uid=?`, uid).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// liveRefreshSQL keeps a holder's free node claims alive while one of
// its tier nodes heartbeats: seen follows the newest heartbeat
// (instance_registrations.last_issued_at) of the holder's tier-license
// instances, so a claim is purged only Retention after its node stopped.
const liveRefreshSQL = `UPDATE free_benefit_claims SET seen=(SELECT MAX(r.last_issued_at) FROM instance_registrations r
 JOIN central_order_licenses l ON l.order_id=r.order_id AND l.owner_id=r.owner_id
 WHERE r.owner_id=free_benefit_claims.uid AND l.product_ref=? AND r.last_issued_at IS NOT NULL)
 WHERE benefit=? AND seen<(SELECT COALESCE(MAX(r.last_issued_at),0) FROM instance_registrations r
 JOIN central_order_licenses l ON l.order_id=r.order_id AND l.owner_id=r.owner_id
 WHERE r.owner_id=free_benefit_claims.uid AND l.product_ref=? AND r.last_issued_at IS NOT NULL)`

// TierProductRef is licensing.TierProductRef (kept here so this package
// stays a leaf; nodeinstall's test pins the equality).
const TierProductRef = "openwises-tier"

func missingTable(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}

// RefreshLive refreshes the claims of holders whose free node still
// heartbeats. Runs in autocommit on db (never inside a transaction, so
// a store without the licensing tables just skips it).
func RefreshLive(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, liveRefreshSQL, TierProductRef, BenefitFreeNode, TierProductRef)
	if missingTable(err) {
		return nil
	}
	return err
}

// PurgeClaims deletes claims last seen (or last heartbeating) more than
// Retention ago. Call it after RefreshLive.
func PurgeClaims(ctx context.Context, q Querier, now int64) error {
	_, err := q.ExecContext(ctx, `DELETE FROM free_benefit_claims WHERE seen<?`, now-Retention)
	return err
}

// Purge deletes signup records, device keys and reviews older than
// Retention (claims: PurgeClaims, after RefreshLive).
func Purge(ctx context.Context, q Querier, now int64) error {
	cut := now - Retention
	for _, stmt := range []string{
		`DELETE FROM signup_devices WHERE created<?`,
		`DELETE FROM account_device_keys WHERE last_seen<?`,
		`DELETE FROM free_benefit_reviews WHERE (state='pending' AND created<?) OR (state<>'pending' AND decided_at<?)`,
	} {
		args := []any{cut}
		if strings.Count(stmt, "?") == 2 {
			args = append(args, cut)
		}
		if _, err := q.ExecContext(ctx, stmt, args...); err != nil {
			return err
		}
	}
	return nil
}

// Decision is the outcome of Acquire.
type Decision struct {
	Allowed  bool
	Override bool   // allowed by an administrator's approval
	Reason   string // why it was refused
	OtherUID string // the account that holds the benefit on that device
}

func reasonOf(key string) string {
	switch {
	case strings.HasPrefix(key, "m:"):
		return ReasonMachine
	case strings.HasPrefix(key, "e:"):
		return ReasonEmail
	}
	return ReasonDevice
}

func accountKeys(ctx context.Context, q Querier, uid, email string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT key FROM account_device_keys WHERE uid=? ORDER BY key`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if k := EmailKey(email); k != "" {
		keys = append(keys, k)
	}
	return keys, nil
}

// holder returns the account holding benefit on key ("" = none).
func holder(ctx context.Context, q Querier, benefit, key string) (string, error) {
	var uid string
	err := q.QueryRowContext(ctx, `SELECT uid FROM free_benefit_claims WHERE benefit=? AND key=?`, benefit, key).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return uid, err
}

// conflict returns the first key of keys held by another account.
func conflict(ctx context.Context, q Querier, benefit, uid string, keys []string) (string, string, error) {
	for _, k := range keys {
		other, err := holder(ctx, q, benefit, k)
		if err != nil {
			return "", "", err
		}
		if other != "" && other != uid {
			return k, other, nil
		}
	}
	return "", "", nil
}

func queueReview(ctx context.Context, q Querier, uid, benefit, reason, other string, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO free_benefit_reviews(uid,benefit,reason,other_uid,created,state) VALUES(?,?,?,?,?,?)
 ON CONFLICT(uid,benefit) DO UPDATE SET reason=excluded.reason,other_uid=excluded.other_uid
 WHERE free_benefit_reviews.state='pending'`, uid, benefit, reason, other, now, StatePending)
	return err
}

// Acquire decides whether account uid (with e-mail address email) may
// use benefit now, extra being device keys seen in this request (e.g.
// the node machine key). On success the account becomes (or stays) the
// holder of every one of its keys; on refusal the case is queued for
// review. Run it inside one transaction (see AcquireDB).
func Acquire(ctx context.Context, q Querier, benefit, uid, email string, extra []string, now int64) (Decision, error) {
	if err := Purge(ctx, q, now); err != nil {
		return Decision{}, err
	}
	for _, k := range extra {
		if err := NoteKey(ctx, q, uid, k, now); err != nil {
			return Decision{}, err
		}
	}
	keys, err := accountKeys(ctx, q, uid, email)
	if err != nil {
		return Decision{}, err
	}
	var state string
	err = q.QueryRowContext(ctx, `SELECT state FROM free_benefit_reviews WHERE uid=? AND benefit=?`, uid, benefit).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Decision{}, err
	}
	switch state {
	case StateDenied:
		return Decision{Reason: ReasonDenied}, nil
	case StateApproved:
		// Override: granted, without taking the device from its holder.
		if err := claim(ctx, q, benefit, uid, keys, now); err != nil {
			return Decision{}, err
		}
		return Decision{Allowed: true, Override: true}, nil
	}
	if IsDisposable(email) {
		return Decision{Reason: ReasonDisposable}, queueReview(ctx, q, uid, benefit, ReasonDisposable, "", now)
	}
	if k, other, err := conflict(ctx, q, benefit, uid, keys); err != nil {
		return Decision{}, err
	} else if k != "" {
		r := reasonOf(k)
		return Decision{Reason: r, OtherUID: other}, queueReview(ctx, q, uid, benefit, r, other, now)
	}
	if err := claim(ctx, q, benefit, uid, keys, now); err != nil {
		return Decision{}, err
	}
	// A concurrent claim may have won a key between the check and the
	// insert: the first holder keeps it.
	if k, other, err := conflict(ctx, q, benefit, uid, keys); err != nil {
		return Decision{}, err
	} else if k != "" {
		r := reasonOf(k)
		return Decision{Reason: r, OtherUID: other}, queueReview(ctx, q, uid, benefit, r, other, now)
	}
	return Decision{Allowed: true}, nil
}

func claim(ctx context.Context, q Querier, benefit, uid string, keys []string, now int64) error {
	for _, k := range keys {
		if _, err := q.ExecContext(ctx, `INSERT INTO free_benefit_claims(benefit,key,uid,created,seen) VALUES(?,?,?,?,?)
 ON CONFLICT(benefit,key) DO NOTHING`, benefit, k, uid, now, now); err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, `UPDATE free_benefit_claims SET seen=? WHERE benefit=? AND key=? AND uid=?`,
			now, benefit, k, uid); err != nil {
			return err
		}
	}
	return nil
}

// AcquireDB runs Acquire in its own transaction on db.
func AcquireDB(db *sql.DB, benefit, uid, email string, extra []string, now int64) (Decision, error) {
	ctx := context.Background()
	if err := RefreshLive(ctx, db); err != nil {
		return Decision{}, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Decision{}, err
	}
	if err := PurgeClaims(ctx, tx, now); err != nil {
		_ = tx.Rollback()
		return Decision{}, err
	}
	d, err := Acquire(ctx, tx, benefit, uid, email, extra, now)
	if err != nil {
		_ = tx.Rollback()
		return Decision{}, err
	}
	return d, tx.Commit()
}

// SharesDevice reports whether accounts a and b were seen on a common
// device key or share one mailbox (normalized e-mail). Used to refuse a
// referral of oneself from a second account.
func SharesDevice(ctx context.Context, q Querier, a, b string) (bool, error) {
	if a == "" || b == "" || a == b {
		return a != "" && a == b, nil
	}
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM account_device_keys x JOIN account_device_keys y ON x.key=y.key
 WHERE x.uid=? AND y.uid=? LIMIT 1`, a, b).Scan(&one)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	var ea, eb sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT email FROM accounts WHERE id=?`, a).Scan(&ea); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := q.QueryRowContext(ctx, `SELECT email FROM accounts WHERE id=?`, b).Scan(&eb); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	ka, kb := EmailKey(ea.String), EmailKey(eb.String)
	return ka != "" && ka == kb, nil
}
