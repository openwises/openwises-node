package ops

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"sync"
	"time"
)

const expiryDay int64 = 86400

var (
	ErrNoticeConfiguration = errors.New("expiration notice: invalid server configuration")
	ErrNoticeStore         = errors.New("expiration notice: storage failed; inspect marked accounts before another attempt")
	ErrNoticeCommitUnknown = errors.New("expiration notice: marker commit result unknown; no delivery attempted")
	ErrNoticeSend          = errors.New("expiration notice: delivery failed")
	ErrNoticeSendUnknown   = errors.New("expiration notice: delivery result unconfirmed; do not automatically resend")
	ErrNoticeAudit         = errors.New("expiration notice: delivery audit not confirmed; inspect before another attempt")
)

// ExpiringMessage is explicit personal delivery data for the deployment-owned
// mail adapter. Formatting/JSON never exports a recipient or message body.
type ExpiringMessage struct{ To, Subject, Text string }

func (ExpiringMessage) String() string     { return "OpenWisesExpiringMessage(redacted)" }
func (m ExpiringMessage) GoString() string { return m.String() }
func (ExpiringMessage) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesExpiringMessage"}`), nil
}

// NoticeDelivery describes the actual adapter observation, not a send command.
// Delivered requires a positive adapter confirmation and Attempted=true. A
// non-attempt (e.g. disabled mail configuration) must not claim delivery.
type NoticeDelivery struct{ Attempted, Delivered bool }
type ExpiringSender interface {
	Send(context.Context, ExpiringMessage) (NoticeDelivery, error)
}
type ExpiringNotifier struct {
	DB         *sql.DB
	Sender     ExpiringSender
	NoticeDays int64
	BaseURL    string
	Now        func() time.Time
	mu         sync.Mutex
}
type ExpiringResult struct {
	UserID                                 int64
	Selected, Marked, MarkerOutcomeUnknown bool
	Attempted, Delivered, DeliveryUnknown  bool
	AuditRecorded, AuditOutcomeUnknown     bool
}
type ExpiringOutcome struct {
	Result ExpiringResult
	Err    error
}
type expiringCandidate struct {
	id, expiry        int64
	name, email, lang string
}

func (n *ExpiringNotifier) now() int64 {
	if n.Now != nil {
		return n.Now().Unix()
	}
	return time.Now().Unix()
}

// expiryDays matches Python round-to-nearest/ties-to-even for the positive
// integer seconds selected by this operation; max(1,round(...)) is retained.
func expiryDays(seconds int64) int64 {
	q, r := seconds/expiryDay, seconds%expiryDay
	if r > expiryDay/2 || (r == expiryDay/2 && q%2 != 0) {
		q++
	}
	if q < 1 {
		return 1
	}
	return q
}
func expiryMessage(c expiringCandidate, now int64, portal string) ExpiringMessage {
	days := expiryDays(c.expiry - now)
	if c.lang == "en" {
		return ExpiringMessage{c.email, "Your OpenWises AI API account is about to expire", fmt.Sprintf("%s, hello:\n\nYour OpenWises account will expire in about %d day(s). After expiry the key stops working; to renew, please contact the admin.\n\n%s\n", c.name, days, portal)}
	}
	return ExpiringMessage{c.email, "你的 OpenWises AI 接口账户即将到期", fmt.Sprintf("%s，你好：\n\n你的 OpenWises 账户将在约 %d 天后到期。到期后 key 会停止使用，续期请联系管理员。\n\n%s\n", c.name, days, portal)}
}
func noticeRollback(c *sql.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, e := c.ExecContext(ctx, "ROLLBACK"); e != nil {
		c.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// ExpiringNotices ports the source mark-before-send policy. All selected rows
// are committed marked before any adapter call, even rows without an email.
// Failed/disabled delivery retains that marker and is NOT automatically retried.
// A crash between marking and sending can therefore leave an unsent reminder;
// this is a retained source limit, not exactly-once/outbox delivery.
func (n *ExpiringNotifier) ExpiringNotices(ctx context.Context) ([]ExpiringOutcome, error) {
	if n == nil || n.DB == nil || n.Sender == nil {
		return nil, ErrUnavailable
	}
	u, e := url.Parse(n.BaseURL)
	if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(n.BaseURL, "\r\n\x00") {
		return nil, ErrNoticeConfiguration
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if n.NoticeDays <= 0 {
		return []ExpiringOutcome{}, nil
	}
	if n.NoticeDays > math.MaxInt64/expiryDay {
		return nil, ErrNoticeConfiguration
	}
	window := n.NoticeDays * expiryDay
	if now > math.MaxInt64-window {
		return nil, ErrNoticeConfiguration
	}
	candidates, out, e := n.mark(ctx, now, now+window)
	if e != nil {
		return out, e
	}
	for i, c := range candidates {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		if c.email == "" {
			continue
		}
		msg := expiryMessage(c, now, n.BaseURL+"/portal")
		delivery, sendErr := n.Sender.Send(ctx, msg)
		out[i].Result.Attempted = delivery.Attempted
		if delivery.Delivered && (!delivery.Attempted || sendErr != nil) {
			out[i].Result.DeliveryUnknown = true
			out[i].Err = ErrNoticeSendUnknown
			return out, ErrNoticeSendUnknown
		}
		out[i].Result.Delivered = delivery.Delivered
		if !delivery.Delivered && sendErr == nil {
			if delivery.Attempted {
				out[i].Result.DeliveryUnknown = true
				out[i].Err = ErrNoticeSendUnknown
			}
			continue
		}
		action, detail := "mail.sent", msg.Subject
		if sendErr != nil {
			action = "mail.failed"
			detail = "OpenWises expiration reminder delivery failed"
			out[i].Err = ErrNoticeSend
			out[i].Result.DeliveryUnknown = delivery.Attempted
		}
		recorded, unknown, auditErr := n.audit(ctx, c.name, action, detail)
		out[i].Result.AuditRecorded = recorded
		out[i].Result.AuditOutcomeUnknown = unknown
		if auditErr != nil {
			out[i].Err = auditErr
			return out, auditErr
		}
	}
	return out, nil
}
func (n *ExpiringNotifier) mark(ctx context.Context, now, upper int64) ([]expiringCandidate, []ExpiringOutcome, error) {
	c, e := n.DB.Conn(ctx)
	if e != nil {
		return nil, nil, ErrNoticeStore
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return nil, nil, ErrNoticeStore
	}
	committed := false
	defer func() {
		if !committed {
			noticeRollback(c)
		}
	}()
	var langColumns int
	if e = c.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('users','main') WHERE name='lang'`).Scan(&langColumns); e != nil {
		return nil, nil, ErrNoticeStore
	}
	query := `SELECT id,username,email,expires_at,'zh' FROM main.users WHERE status='active' AND expires_at>? AND expires_at<=? AND notified_expiring_at IS NULL ORDER BY id`
	if langColumns == 1 {
		query = `SELECT id,username,email,expires_at,COALESCE(lang,'zh') FROM main.users WHERE status='active' AND expires_at>? AND expires_at<=? AND notified_expiring_at IS NULL ORDER BY id`
	}
	rows, e := c.QueryContext(ctx, query, now, upper)
	if e != nil {
		return nil, nil, ErrNoticeStore
	}
	var selected []expiringCandidate
	for rows.Next() {
		var v expiringCandidate
		if e = rows.Scan(&v.id, &v.name, &v.email, &v.expiry, &v.lang); e != nil {
			rows.Close()
			return nil, nil, ErrNoticeStore
		}
		selected = append(selected, v)
	}
	e = rows.Err()
	closeErr := rows.Close()
	if e != nil || closeErr != nil {
		return nil, nil, ErrNoticeStore
	}
	out := make([]ExpiringOutcome, len(selected))
	for i, v := range selected {
		out[i].Result = ExpiringResult{UserID: v.id, Selected: true}
	}
	for _, v := range selected {
		r, e := c.ExecContext(ctx, `UPDATE main.users SET notified_expiring_at=? WHERE id=? AND notified_expiring_at IS NULL`, now, v.id)
		if e != nil {
			return nil, out, ErrNoticeStore
		}
		count, e := r.RowsAffected()
		if e != nil || count != 1 {
			return nil, out, ErrNoticeStore
		}
		var mark int64
		if e = c.QueryRowContext(ctx, `SELECT notified_expiring_at FROM main.users WHERE id=?`, v.id).Scan(&mark); e != nil || mark != now {
			return nil, out, ErrNoticeStore
		}
	}
	if _, e = c.ExecContext(ctx, "COMMIT"); e != nil {
		for i := range out {
			out[i].Result.MarkerOutcomeUnknown = true
			out[i].Err = ErrNoticeCommitUnknown
		}
		return nil, out, ErrNoticeCommitUnknown
	}
	committed = true
	for i := range out {
		out[i].Result.Marked = true
	}
	return selected, out, nil
}
func (n *ExpiringNotifier) audit(ctx context.Context, name, action, detail string) (bool, bool, error) {
	c, e := n.DB.Conn(ctx)
	if e != nil {
		return false, false, ErrNoticeAudit
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return false, false, ErrNoticeAudit
	}
	committed := false
	defer func() {
		if !committed {
			noticeRollback(c)
		}
	}()
	if _, e = c.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES('system',?,?,?,?)`, action, name, detail, n.now()); e != nil {
		return false, false, ErrNoticeAudit
	}
	if _, e = c.ExecContext(ctx, "COMMIT"); e != nil {
		return false, true, ErrNoticeAudit
	}
	committed = true
	return true, false, nil
}
