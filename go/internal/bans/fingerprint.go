package bans

// fingerprint.go — the re-registration blocklist (-14b). Identifiers of a
// banned account are stored only as HMAC-SHA256 under one pepper (a 0600
// file in the customer state directory, created on first use, never
// printed), domain-separated by kind, after normalising the value. They
// are captured when a wind-down starts, again at permanent, and at a
// buyer's permanent ban.
//
// Matching (sign-up, sharer onboarding, payout-method save, node
// install): a payout / upstream / email / phone match refuses with the
// neutral ErrRestricted; one device_key or machine match holds for review
// (ErrReview); two or more weak matches refuse. Every match opens a
// ban_match_reviews row; an administrator's 「放行」 lets that same attempt
// through next time. A match never bans anyone by itself.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Fingerprint kinds.
const (
	FPPayout   = "payout"
	FPEmail    = "email"
	FPPhone    = "phone"
	FPDevice   = "device_key"
	FPMachine  = "machine"
	FPUpstream = "upstream" // ready; the centre stores no upstream AI account address yet
)

// strongKinds refuse on a single match.
var strongKinds = map[string]bool{FPPayout: true, FPEmail: true, FPPhone: true, FPUpstream: true}

// Review actions (where the attempt came from).
const (
	ActionSignup  = "signup"
	ActionRoleAdd = "sharer_onboarding"
	ActionPayout  = "payout_method"
	ActionInstall = "node_install"
)

// PepperFile is the pepper's file name in the customer state directory.
const PepperFile = "ban-fingerprint.pepper"

// FingerprintSchema is the additive DDL (appended to Schema).
var FingerprintSchema = []string{
	`CREATE TABLE IF NOT EXISTS ban_fingerprints(kind TEXT NOT NULL,hash TEXT NOT NULL,uid TEXT NOT NULL,source TEXT NOT NULL,created INTEGER NOT NULL,PRIMARY KEY(kind,hash))`,
	`CREATE TABLE IF NOT EXISTS ban_match_reviews(id TEXT PRIMARY KEY,action TEXT NOT NULL,attempt_ref TEXT NOT NULL,attempt_key TEXT NOT NULL,
    matched_uid TEXT NOT NULL,kinds TEXT NOT NULL,strength TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',decided_at INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS ban_match_reviews_state ON ban_match_reviews(state,created)`,
	`CREATE INDEX IF NOT EXISTS ban_match_reviews_key ON ban_match_reviews(attempt_key,action)`,
}

func init() { Schema = append(Schema, FingerprintSchema...) }

// LoadPepper reads (or creates, 0600) the pepper in root.
func LoadPepper(root string) ([]byte, error) {
	if root == "" {
		return nil, errors.New("bans: no state directory")
	}
	path := filepath.Join(root, PepperFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		if fi, e := os.Lstat(path); e != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("bans: pepper file must be a private regular file")
		}
		key, e := hex.DecodeString(strings.TrimSpace(string(raw)))
		if e != nil || len(key) < 32 {
			return nil, errors.New("bans: invalid pepper file")
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return LoadPepper(root)
	}
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return key, nil
}

// Ident is one identifier of an account or an attempt (raw value).
type Ident struct{ Kind, Value string }

// Normalize canonicalises value for kind ("" = nothing usable).
func Normalize(kind, value string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return ""
	}
	switch kind {
	case FPEmail, FPUpstream:
		v = strings.ToLower(v)
		at := strings.LastIndex(v, "@")
		if at <= 0 || at == len(v)-1 {
			return ""
		}
		local, domain := v[:at], v[at+1:]
		if i := strings.IndexByte(local, '+'); i > 0 {
			local = local[:i]
		}
		if domain == "gmail.com" || domain == "googlemail.com" {
			local, domain = strings.ReplaceAll(local, ".", ""), "gmail.com"
		}
		return local + "@" + domain
	case FPPhone:
		var b strings.Builder
		for _, r := range v {
			if r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		if b.Len() < 6 {
			return ""
		}
		return b.String()
	case FPPayout:
		// "paypal:<email>", "bank:<account>|<swift>", "crypto:<address>".
		p, rest, ok := strings.Cut(v, ":")
		if !ok || rest == "" {
			return ""
		}
		switch p {
		case "paypal":
			if e := Normalize(FPEmail, rest); e != "" {
				return "paypal:" + e
			}
			return ""
		case "bank":
			strip := func(s string) string {
				return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", ".", "").Replace(strings.TrimSpace(s)))
			}
			acct, swift, _ := strings.Cut(rest, "|")
			if acct = strip(acct); acct == "" {
				return ""
			}
			return "bank:" + acct + "|" + strip(swift)
		case "crypto":
			a := strings.TrimSpace(rest)
			if strings.HasPrefix(strings.ToLower(a), "0x") {
				a = strings.ToLower(a)
			}
			return "crypto:" + a
		}
		return ""
	}
	return strings.ToLower(v)
}

// Hash is HMAC-SHA256(pepper, "openwises-ban/v1|kind|normalised").
func Hash(pepper []byte, kind, value string) string {
	n := Normalize(kind, value)
	if n == "" || len(pepper) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte("openwises-ban/v1|" + kind + "|" + n))
	return hex.EncodeToString(m.Sum(nil))
}

// PayoutIdents are the payout identifiers of one stored method.
func PayoutIdents(paypal, bankAccount, swift, crypto string) []Ident {
	var out []Ident
	if strings.TrimSpace(paypal) != "" {
		out = append(out, Ident{FPPayout, "paypal:" + paypal})
	}
	if strings.TrimSpace(bankAccount) != "" {
		out = append(out, Ident{FPPayout, "bank:" + bankAccount + "|" + swift})
	}
	if strings.TrimSpace(crypto) != "" {
		out = append(out, Ident{FPPayout, "crypto:" + crypto})
	}
	return out
}

// AccountIdents collects uid's identifiers from the store (missing
// tables are skipped): verified e-mail and recovery e-mail, payout
// method, Desktop / sign-up device keys, node machine keys.
func AccountIdents(ctx context.Context, q Querier, uid string) ([]Ident, error) {
	var out []Ident
	one := func(query string, kind string, wrap func(string) string) error {
		rows, err := q.QueryContext(ctx, query, uid)
		if MissingTable(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return err
			}
			if wrap != nil {
				v = wrap(v)
			}
			out = append(out, Ident{kind, v})
		}
		return rows.Err()
	}
	if err := one(`SELECT COALESCE(email,'') FROM accounts WHERE id=? AND verified=1`, FPEmail, nil); err != nil {
		return nil, err
	}
	if err := one(`SELECT email FROM recovery_emails WHERE uid=?`, FPEmail, nil); err != nil {
		return nil, err
	}
	if err := one(`SELECT key FROM account_device_keys WHERE uid=?`, FPDevice, nil); err != nil {
		return nil, err
	}
	if err := one(`SELECT device_key FROM signup_devices WHERE uid=?`, FPDevice, nil); err != nil {
		return nil, err
	}
	if err := one(`SELECT key FROM free_benefit_claims WHERE uid=? AND key LIKE 'm:%'`, FPMachine, nil); err != nil {
		return nil, err
	}
	var pp, acct, swift, crypto string
	err := q.QueryRowContext(ctx, `SELECT paypal_email,bank_account,bank_swift,crypto_address FROM sharer_payout_methods WHERE uid=?`, uid).Scan(&pp, &acct, &swift, &crypto)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !MissingTable(err) {
		return nil, err
	}
	out = append(out, PayoutIdents(pp, acct, swift, crypto)...)
	return out, nil
}

// Capture stores uid's identifiers (idempotent; a hash first stored for
// another banned account keeps that account). It returns how many kinds
// of identifier were found.
func Capture(ctx context.Context, c Execer, pepper []byte, uid, source string, now int64) (int, error) {
	idents, err := AccountIdents(ctx, c, uid)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range idents {
		h := Hash(pepper, id.Kind, id.Value)
		if h == "" {
			continue
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO ban_fingerprints(kind,hash,uid,source,created) VALUES(?,?,?,?,?) ON CONFLICT(kind,hash) DO NOTHING`, id.Kind, h, uid, source, now); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Match is the result of screening an attempt.
type Match struct {
	Kinds      []string // matched kinds, sorted, de-duplicated
	MatchedUID string   // the banned account the first strongest match belongs to
	Strength   string   // "" (none) | "strong" | "weak" | "weak_multi"
}

// Screen looks idents up in the blocklist. self (the attempting account,
// "" for a sign-up) never matches its own captured rows.
func Screen(ctx context.Context, q Querier, pepper []byte, self string, idents []Ident) (Match, error) {
	var m Match
	seen := map[string]bool{}
	weak := 0
	strongUID, weakUID := "", ""
	for _, id := range idents {
		h := Hash(pepper, id.Kind, id.Value)
		if h == "" {
			continue
		}
		var uid string
		err := q.QueryRowContext(ctx, `SELECT uid FROM ban_fingerprints WHERE kind=? AND hash=?`, id.Kind, h).Scan(&uid)
		if errors.Is(err, sql.ErrNoRows) || MissingTable(err) {
			continue
		}
		if err != nil {
			return Match{}, err
		}
		if uid == self && self != "" {
			continue
		}
		key := id.Kind + "|" + h
		if seen[key] {
			continue
		}
		seen[key] = true
		if strongKinds[id.Kind] {
			if strongUID == "" {
				strongUID = uid
			}
		} else {
			weak++
			if weakUID == "" {
				weakUID = uid
			}
		}
		m.Kinds = append(m.Kinds, id.Kind)
	}
	sort.Strings(m.Kinds)
	m.Kinds = dedupe(m.Kinds)
	switch {
	case strongUID != "":
		m.Strength, m.MatchedUID = "strong", strongUID
	case weak >= 2:
		m.Strength, m.MatchedUID = "weak_multi", weakUID
	case weak == 1:
		m.Strength, m.MatchedUID = "weak", weakUID
	}
	return m, nil
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// AttemptKey keys an attempt for 「放行」 (HMAC of the attempting
// identity: the account id, or the normalised e-mail of a sign-up).
func AttemptKey(pepper []byte, attempt string) string {
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte("openwises-ban/attempt|" + strings.ToLower(strings.TrimSpace(attempt))))
	return hex.EncodeToString(m.Sum(nil))
}

// Check screens one attempt and records a review on a match. It returns
// nil (no match, or an administrator allowed this attempt), ErrReview (one
// weak match: held) or ErrRestricted (strong or several weak matches).
// attemptRef is what the admin queue shows (masked e-mail or uid).
func Check(ctx context.Context, c Execer, pepper []byte, action, attempt, attemptRef, self string, idents []Ident, now int64) error {
	if len(pepper) == 0 {
		return nil
	}
	m, err := Screen(ctx, c, pepper, self, idents)
	if err != nil {
		return ErrRestricted
	}
	if m.Strength == "" {
		return nil
	}
	key := AttemptKey(pepper, attempt)
	var allowed int
	if err := c.QueryRowContext(ctx, `SELECT count(*) FROM ban_match_reviews WHERE attempt_key=? AND action=? AND matched_uid=? AND state='allowed'`, key, action, m.MatchedUID).Scan(&allowed); err == nil && allowed > 0 {
		return nil
	}
	var open int
	_ = c.QueryRowContext(ctx, `SELECT count(*) FROM ban_match_reviews WHERE attempt_key=? AND action=? AND matched_uid=? AND state='open'`, key, action, m.MatchedUID).Scan(&open)
	if open == 0 {
		raw := make([]byte, 12)
		_, _ = rand.Read(raw)
		if _, err := c.ExecContext(ctx, `INSERT INTO ban_match_reviews(id,action,attempt_ref,attempt_key,matched_uid,kinds,strength,state,created) VALUES(?,?,?,?,?,?,?,'open',?)`,
			"bmr_"+hex.EncodeToString(raw), action, attemptRef, key, m.MatchedUID, strings.Join(m.Kinds, ","), m.Strength, now); err != nil && !MissingTable(err) {
			return ErrRestricted
		}
	}
	if m.Strength == "weak" {
		return ErrReview
	}
	return ErrRestricted
}

// Review is one ban_match_reviews row.
type Review struct {
	ID, Action, AttemptRef, MatchedUID, Kinds, Strength, State string
	Created                                                    int64
	DecidedBy                                                  string
	DecidedAt                                                  int64
}

// Reviews lists reviews in state ("" = all), newest first.
func Reviews(ctx context.Context, q Querier, state string, limit int) ([]Review, error) {
	where, args := ``, []any{}
	if state != "" {
		where, args = ` WHERE state=?`, append(args, state)
	}
	rows, err := q.QueryContext(ctx, `SELECT id,action,attempt_ref,matched_uid,kinds,strength,state,created,decided_by,decided_at FROM ban_match_reviews`+where+` ORDER BY created DESC LIMIT ?`, append(args, limit)...)
	if MissingTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Review
	for rows.Next() {
		var r Review
		if err := rows.Scan(&r.ID, &r.Action, &r.AttemptRef, &r.MatchedUID, &r.Kinds, &r.Strength, &r.State, &r.Created, &r.DecidedBy, &r.DecidedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecideReview marks an open review allowed or refused (idempotent:
// a decided review is left as it is and reported back).
func DecideReview(ctx context.Context, c Execer, id string, allow bool, actor string, now int64) (string, error) {
	state := "refused"
	if allow {
		state = "allowed"
	}
	res, err := c.ExecContext(ctx, `UPDATE ban_match_reviews SET state=?,decided_by=?,decided_at=? WHERE id=? AND state='open'`, state, actor, now, id)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return state, Audit(ctx, c, actor, "ban.review_"+state+":"+id, now)
	}
	var cur string
	if err := c.QueryRowContext(ctx, `SELECT state FROM ban_match_reviews WHERE id=?`, id).Scan(&cur); err != nil {
		return "", ErrInput
	}
	return cur, nil
}
