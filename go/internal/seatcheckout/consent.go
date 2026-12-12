package seatcheckout

// consent.go — the buyer's region confirmation before a seat checkout
// (owner 2026-11-14): the checkout form carries a required tick box, the
// portal refuses a POST without it (ErrRegionConsent), and the tick is
// stored with the order (seat_order_consents: when, which text version,
// which customer) for the audit trail.

import (
	"context"
	"database/sql"
)

// RegionConsentVersion names the confirmation text below; change it with
// the text.
const RegionConsentVersion = "region-2026-11-14"

// RegionConsentZh / RegionConsentEn are the confirmation shown before payment.
const (
	RegionConsentZh = "我确认不在 Anthropic 不支持的国家和地区（包括中国大陆、香港、澳门）使用本服务；违规使用责任由我自行承担。"
	RegionConsentEn = "I confirm that I will not use this service in countries or regions Anthropic does not support (including mainland China, Hong Kong and Macao); I am responsible for any use that breaks this."
)

// Refund policy (c91, coordinator 2026-12-06): one sentence everywhere,
// 「退款需分享者同意 · 联系分享者 ↗」; the platform service fee stays
// non-refundable. The checkout has ONE tick (the region confirmation),
// which also records this sentence (NoRefundConsentVersion).
const (
	NoRefundZh        = "退款需分享者同意；平台服务费不退。"
	NoRefundEn        = "Refunds need the sharer's agreement; the platform service fee is not refunded."
	NoRefundConsentZh = "退款需分享者同意"
	NoRefundConsentEn = "Refunds need the sharer's agreement"
	// NoRefundConsentVersion is stored with the order next to the region
	// confirmation (seat_order_consents.version "<region>+<refund>").
	NoRefundConsentVersion = "refund-2026-12-06"
)

// ErrNoRefundConsent: kept for old forms; the single tick covers it now.
var ErrNoRefundConsent = &Error{"no_refund_consent", "请先勾选上面的确认，再前往付款。", "Tick the confirmation above before you continue to payment."}

// ErrRegionConsent: the confirmation was not ticked.
var ErrRegionConsent = &Error{"region_consent", "请先勾选上面的确认，再前往付款。", "Tick the confirmation above before you continue to payment."}

// ConsentSchema stores one confirmation per order.
const ConsentSchema = `CREATE TABLE IF NOT EXISTS seat_order_consents(order_ref TEXT PRIMARY KEY,version TEXT NOT NULL,
    consented_at INTEGER NOT NULL,customer_id TEXT NOT NULL DEFAULT '',buyer_ref TEXT NOT NULL DEFAULT '')`

type consentKey struct{}

// WithRegionConsent marks ctx as carrying the buyer's ticked confirmation
// (at = when it was submitted); Start/StartMarket store it with the order.
func WithRegionConsent(ctx context.Context, at int64) context.Context {
	return context.WithValue(ctx, consentKey{}, at)
}

type noRefundKey struct{}

// WithNoRefundConsent marks ctx as carrying the ticked no-refund box; the
// portal refuses a checkout POST without it (ErrNoRefundConsent).
func WithNoRefundConsent(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRefundKey{}, true)
}

func recordConsent(ctx context.Context, c *sql.Conn, ref, customerID, buyerRef string) error {
	at, ok := ctx.Value(consentKey{}).(int64)
	if !ok {
		return nil
	}
	if _, err := c.ExecContext(ctx, ConsentSchema); err != nil {
		return err
	}
	version := RegionConsentVersion
	if ok, _ := ctx.Value(noRefundKey{}).(bool); ok {
		version += "+" + NoRefundConsentVersion
	}
	_, err := c.ExecContext(ctx, `INSERT INTO seat_order_consents(order_ref,version,consented_at,customer_id,buyer_ref) VALUES(?,?,?,?,?)
ON CONFLICT(order_ref) DO NOTHING`, ref, version, at, customerID, buyerRef)
	return err
}

// OrderConsent returns the stored confirmation of an order ("" = none).
func (s *Service) OrderConsent(ref string) (version string, at int64) {
	_ = s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT version,consented_at FROM seat_order_consents WHERE order_ref=?`, ref).Scan(&version, &at)
	})
	return version, at
}
