package desktopapi

// Chat key handoff (owner 2026-11-11, OpenWises Desktop 0.2 chat):
// a new device of an account asks for the account's chat data key and an
// already signed-in device of the same account approves. The centre only
// relays: the new device's X25519 public key, a short device label, and
// the approving device's sealed envelope (its one-time X25519 public key,
// a nonce and the XChaCha20-Poly1305 ciphertext of the 32-byte key). The
// centre cannot open the envelope. Requests live 10 minutes; at most 3 are
// pending per account; only the requesting sign-in can read the envelope;
// only another sign-in of the same account can approve or deny. Contract:
// docs/desktop-api.md §3.5.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode"
)

// ScopeKeyHandoff lets a sign-in relay chat key envelopes. It is not part
// of the default scope set (AllScopes): the app asks for it explicitly.
const ScopeKeyHandoff = "keys:handoff"

// KnownScopes are every scope an authorization request may name, in
// canonical order.
var KnownScopes = []string{ScopeSubscriptions, ScopeWorkspaces, ScopeNodes, ScopeKeyHandoff, ScopeWebHandoff, ScopeNodeInstall}

// Key handoff limits.
const (
	HandoffTTL        = 600 // seconds a request lives
	HandoffMaxPending = 3   // pending requests per account
	HandoffLimit      = 30  // key-handoff calls per minute per sign-in
	handoffBodyMax    = 4096
)

// HandoffSchema is the additive DDL for the relay table.
var HandoffSchema = []string{
	`CREATE TABLE IF NOT EXISTS desktop_key_handoff(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,grant_id TEXT NOT NULL,device TEXT NOT NULL,
    requester_pub TEXT NOT NULL,created INTEGER NOT NULL,expires_at INTEGER NOT NULL,status TEXT NOT NULL,
    approver_pub TEXT NOT NULL DEFAULT '',nonce TEXT NOT NULL DEFAULT '',ciphertext TEXT NOT NULL DEFAULT '',decided_grant TEXT NOT NULL DEFAULT '',decided_at INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS desktop_key_handoff_customer ON desktop_key_handoff(customer_id,expires_at)`,
}

func init() { Schema = append(Schema, HandoffSchema...) }

// HandoffBodyMax is the largest request body accepted.
func HandoffBodyMax() int64 { return handoffBodyMax }

// Key handoff refusals.
var (
	ErrHandoffNotFound = &Error{"not_found", 404, "找不到这个请求，可能已过期。", "This request was not found or has expired."}
	ErrHandoffLimit    = &Error{"too_many_requests", 429, "等待批准的请求太多，请先处理或稍后再试。", "Too many requests are waiting. Handle them or try again later."}
	ErrHandoffState    = &Error{"conflict", 409, "这个请求已经处理过了。", "This request was already handled."}
	ErrHandoffBad      = &Error{"invalid_request", 400, "请求内容无效。", "The request is not valid."}
	ErrHandoffSelf     = &Error{"forbidden", 403, "请在另一台已登录的设备上批准。", "Approve this on another signed-in device."}
)

var handoffIDRe = regexp.MustCompile(`^kh_[0-9a-f]{32}$`)

// ValidHandoffID reports whether id has the request id shape.
func ValidHandoffID(id string) bool { return handoffIDRe.MatchString(id) }

func b64len(v string, min, max int) bool {
	if len(v) > 4*max/3+4 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(b) >= min && len(b) <= max
}

// ValidX25519 reports a base64url (no padding) 32-byte key that is not all zero.
func ValidX25519(v string) bool {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return false
	}
	for _, x := range b {
		if x != 0 {
			return true
		}
	}
	return false
}

// CleanDevice keeps a short printable device label.
func CleanDevice(v string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(v) {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			continue
		}
		if n == 60 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// Envelope is the approving device's sealed key (all base64url, no padding).
type Envelope struct {
	PublicKey  string `json:"public_key"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Valid checks the shapes only (the centre cannot check the content).
func (e *Envelope) Valid() bool {
	return e != nil && ValidX25519(e.PublicKey) && b64len(e.Nonce, 24, 24) && b64len(e.Ciphertext, 32, 256)
}

// HandoffPending is a request shown to the account's other devices.
type HandoffPending struct {
	ID        string `json:"id"`
	Device    string `json:"device"`
	PublicKey string `json:"public_key"`
	Created   int64  `json:"created"`
	ExpiresAt int64  `json:"expires_at"`
}

// HandoffStatus is what the requesting device polls.
type HandoffStatus struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	ExpiresAt int64     `json:"expires_at"`
	Envelope  *Envelope `json:"envelope"`
}

func pruneHandoff(c *sql.Conn, now int64) error {
	_, err := c.ExecContext(context.Background(), `DELETE FROM desktop_key_handoff WHERE expires_at<=?`, now)
	return err
}

// HandoffCreate opens a request for g's account.
func (s *Service) HandoffCreate(g *Grant, publicKey, device, ip string) (string, int64, *Error, error) {
	if !ValidX25519(publicKey) {
		return "", 0, ErrHandoffBad, nil
	}
	device = CleanDevice(device)
	now := s.Now()
	id := "kh_" + randHex(16)
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if err := pruneHandoff(c, now); err != nil {
			return err
		}
		var n int
		if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM desktop_key_handoff WHERE customer_id=? AND status='pending'`, g.Customer).Scan(&n); err != nil {
			return err
		}
		if n >= HandoffMaxPending {
			refusal = ErrHandoffLimit
			return nil
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO desktop_key_handoff(id,customer_id,grant_id,device,requester_pub,created,expires_at,status) VALUES(?,?,?,?,?,?,?,'pending')`,
			id, g.Customer, g.ID, device, publicKey, now, now+HandoffTTL); err != nil {
			return err
		}
		return audit(c, now, g.Customer, "key_handoff_request", id+" "+device, ip)
	})
	if err != nil || refusal != nil {
		return "", 0, refusal, err
	}
	return id, now + HandoffTTL, nil, nil
}

// HandoffList lists the account's pending requests made by other sign-ins.
func (s *Service) HandoffList(g *Grant) ([]HandoffPending, error) {
	now := s.Now()
	out := []HandoffPending{}
	err := s.Run(true, func(c *sql.Conn) error {
		if err := pruneHandoff(c, now); err != nil {
			return err
		}
		rows, err := c.QueryContext(context.Background(), `SELECT id,device,requester_pub,created,expires_at FROM desktop_key_handoff
            WHERE customer_id=? AND status='pending' AND grant_id<>? ORDER BY created`, g.Customer, g.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p HandoffPending
			if err := rows.Scan(&p.ID, &p.Device, &p.PublicKey, &p.Created, &p.ExpiresAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

type handoffRow struct {
	customer, grant, status, approverPub, nonce, ciphertext string
	expires                                                 int64
}

func loadHandoff(c *sql.Conn, id string, now int64) (*handoffRow, error) {
	var r handoffRow
	err := c.QueryRowContext(context.Background(), `SELECT customer_id,grant_id,status,approver_pub,nonce,ciphertext,expires_at FROM desktop_key_handoff WHERE id=?`, id).
		Scan(&r.customer, &r.grant, &r.status, &r.approverPub, &r.nonce, &r.ciphertext, &r.expires)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && r.expires <= now) {
		return nil, nil
	}
	return &r, err
}

// HandoffGet is the requesting sign-in's view (the envelope once approved).
// Any other caller gets not_found, so ids cannot be probed.
func (s *Service) HandoffGet(g *Grant, id string) (*HandoffStatus, *Error, error) {
	if !ValidHandoffID(id) {
		return nil, ErrHandoffNotFound, nil
	}
	now := s.Now()
	var out *HandoffStatus
	err := s.Run(false, func(c *sql.Conn) error {
		r, err := loadHandoff(c, id, now)
		if err != nil || r == nil || r.customer != g.Customer || r.grant != g.ID {
			return err
		}
		out = &HandoffStatus{ID: id, Status: r.status, ExpiresAt: r.expires}
		if r.status == "approved" {
			out.Envelope = &Envelope{PublicKey: r.approverPub, Nonce: r.nonce, Ciphertext: r.ciphertext}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if out == nil {
		return nil, ErrHandoffNotFound, nil
	}
	return out, nil, nil
}

// HandoffDecide approves (with the envelope) or denies a pending request
// from another sign-in of the same account.
func (s *Service) HandoffDecide(g *Grant, id string, approve bool, env *Envelope, ip string) (*Error, error) {
	if !ValidHandoffID(id) {
		return ErrHandoffNotFound, nil
	}
	if approve && !env.Valid() {
		return ErrHandoffBad, nil
	}
	now := s.Now()
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		r, err := loadHandoff(c, id, now)
		if err != nil {
			return err
		}
		switch {
		case r == nil || r.customer != g.Customer:
			refusal = ErrHandoffNotFound
			return nil
		case r.grant == g.ID:
			refusal = ErrHandoffSelf
			return nil
		case r.status != "pending":
			refusal = ErrHandoffState
			return nil
		}
		ctx := context.Background()
		if approve {
			_, err = c.ExecContext(ctx, `UPDATE desktop_key_handoff SET status='approved',approver_pub=?,nonce=?,ciphertext=?,decided_grant=?,decided_at=? WHERE id=? AND status='pending'`,
				env.PublicKey, env.Nonce, env.Ciphertext, g.ID, now, id)
		} else {
			_, err = c.ExecContext(ctx, `UPDATE desktop_key_handoff SET status='denied',decided_grant=?,decided_at=? WHERE id=? AND status='pending'`, g.ID, now, id)
		}
		if err != nil {
			return err
		}
		ev := "key_handoff_deny"
		if approve {
			ev = "key_handoff_approve"
		}
		return audit(c, now, g.Customer, ev, id, ip)
	})
	return refusal, err
}

// HandoffDelete removes a request of the caller's account (the new device
// after taking the envelope, or any device cancelling).
func (s *Service) HandoffDelete(g *Grant, id, ip string) (*Error, error) {
	if !ValidHandoffID(id) {
		return ErrHandoffNotFound, nil
	}
	now := s.Now()
	var refusal *Error
	err := s.Run(true, func(c *sql.Conn) error {
		res, err := c.ExecContext(context.Background(), `DELETE FROM desktop_key_handoff WHERE id=? AND customer_id=?`, id, g.Customer)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			refusal = ErrHandoffNotFound
			return nil
		}
		return audit(c, now, g.Customer, "key_handoff_delete", id, ip)
	})
	return refusal, err
}
