package seatcheckout

import (
	"database/sql"
	"strings"
)

// Schema is the DDL, applied with the portal core tables (as
// payouts.Schema / instanceoffers.Schema). Additive only.
var Schema = []string{
	ConsentSchema,
	PauseSchema,
	`CREATE TABLE IF NOT EXISTS seat_orders(order_ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,offer_id INTEGER NOT NULL,
    plan_id INTEGER NOT NULL,plan_name TEXT NOT NULL,seats INTEGER NOT NULL,period TEXT NOT NULL,owner_uid TEXT NOT NULL,
    buyer_ref TEXT NOT NULL,price_minor INTEGER NOT NULL,currency TEXT NOT NULL,mode TEXT NOT NULL,status TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',checkout_url TEXT NOT NULL DEFAULT '',payment_intent TEXT NOT NULL DEFAULT '',
    paid_minor INTEGER NOT NULL DEFAULT 0,paid_currency TEXT NOT NULL DEFAULT '',paid_at INTEGER NOT NULL DEFAULT 0,
    refund_status TEXT NOT NULL DEFAULT '',delivered_at INTEGER NOT NULL DEFAULT 0,delivery_count INTEGER NOT NULL DEFAULT 0,
    acked_at INTEGER NOT NULL DEFAULT 0,ack_state TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,updated INTEGER NOT NULL,
    pricing_model TEXT NOT NULL DEFAULT '',service_fee_minor INTEGER NOT NULL DEFAULT 0,processing_fee_minor INTEGER NOT NULL DEFAULT 0,
    total_minor INTEGER NOT NULL DEFAULT 0,service_fee_bps INTEGER NOT NULL DEFAULT 1000,
    pay_method TEXT NOT NULL DEFAULT '',crypto_fee_bps INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS seat_orders_delivery ON seat_orders(instance_id,status,acked_at)`,
	`CREATE INDEX IF NOT EXISTS seat_orders_buyer ON seat_orders(instance_id,buyer_ref,created)`,
	`CREATE INDEX IF NOT EXISTS seat_orders_intent ON seat_orders(payment_intent)`,
	// #39 phase C: one row per seat subscription (seat_ref = the checkout
	// order_ref). pending_action is the Stripe call still to make
	// (cancel_at_period_end | cancel_now), retried until it succeeds.
	`CREATE TABLE IF NOT EXISTS seat_subscriptions(seat_ref TEXT PRIMARY KEY,subscription_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL,owner_uid TEXT NOT NULL,buyer_ref TEXT NOT NULL,offer_id INTEGER NOT NULL,status TEXT NOT NULL,
    period_end INTEGER NOT NULL DEFAULT 0,cancel_at_period_end INTEGER NOT NULL DEFAULT 0,cancel_reason TEXT NOT NULL DEFAULT '',
    pending_action TEXT NOT NULL DEFAULT '',action_attempts INTEGER NOT NULL DEFAULT 0,action_error TEXT NOT NULL DEFAULT '',
    revoked_at INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_subscriptions_sub ON seat_subscriptions(subscription_id)`,
	`CREATE INDEX IF NOT EXISTS seat_subscriptions_action ON seat_subscriptions(pending_action)`,
	// One row per paid seat invoice (= one payout order, order_id =
	// invoice_id); payment_intent/charge link refunds and disputes.
	`CREATE TABLE IF NOT EXISTS seat_invoices(invoice_id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,payment_intent TEXT NOT NULL DEFAULT '',
    charge_id TEXT NOT NULL DEFAULT '',amount_minor INTEGER NOT NULL,currency TEXT NOT NULL,period_end INTEGER NOT NULL,
    paid_at INTEGER NOT NULL,refund_status TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_invoices_intent ON seat_invoices(payment_intent)`,
	`CREATE INDEX IF NOT EXISTS seat_invoices_charge ON seat_invoices(charge_id)`,
	// invoice -> payment links from invoice_payment.paid (API versions
	// whose invoices no longer carry payment_intent); any invoice.
	`CREATE TABLE IF NOT EXISTS seat_invoice_payments(invoice_id TEXT PRIMARY KEY,payment_intent TEXT NOT NULL DEFAULT '',
    charge_id TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL)`,
	// What the instance must apply: grant (paid period) / revoke
	// (refund or lost dispute) / cancel_renewal (auto-renew stopped).
	// delivery_ref is sco_<32 hex>, derived from the cause (idempotent).
	`CREATE TABLE IF NOT EXISTS seat_deliveries(delivery_ref TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,instance_id TEXT NOT NULL,
    kind TEXT NOT NULL,invoice_id TEXT NOT NULL DEFAULT '',period_end INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,
    delivered_at INTEGER NOT NULL DEFAULT 0,delivery_count INTEGER NOT NULL DEFAULT 0,acked_at INTEGER NOT NULL DEFAULT 0,
    ack_state TEXT NOT NULL DEFAULT '',seq INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS seat_deliveries_pending ON seat_deliveries(instance_id,acked_at,seq)`,
}

// orderColumns were added to seat_orders by the buyer-pays model
// (2026-11-21): price_minor stays the seat price; the buyer also paid
// the service and processing lines (total_minor). Rows without them
// (” model) are old-model seats.
var orderColumns = []string{
	"pricing_model TEXT NOT NULL DEFAULT ''",
	"service_fee_minor INTEGER NOT NULL DEFAULT 0",
	"processing_fee_minor INTEGER NOT NULL DEFAULT 0",
	"total_minor INTEGER NOT NULL DEFAULT 0",
	// -15f: the service fee rate the seat was bought at. Rows from before
	// the rate became a setting were all bought at 10% (the default).
	"service_fee_bps INTEGER NOT NULL DEFAULT 1000",
	// -15y: how the order is paid ("" Stripe card, "crypto" PayRam) and,
	// for crypto, the channel fee rate it was bought at (processing_fee_minor
	// then holds the crypto channel fee).
	"pay_method TEXT NOT NULL DEFAULT ''",
	"crypto_fee_bps INTEGER NOT NULL DEFAULT 0",
}

// Migrate adds missing seat_orders columns (after Schema).
func Migrate(db interface {
	QueryRow(string, ...any) *sql.Row
	Exec(string, ...any) (sql.Result, error)
}) error {
	for _, t := range []struct {
		table string
		cols  []string
	}{{"seat_orders", orderColumns}, {"seat_refunds", refundColumns}} {
		for _, col := range t.cols {
			name := strings.Fields(col)[0]
			var n int
			_ = db.QueryRow(`SELECT count(*) FROM pragma_table_info('`+t.table+`') WHERE name=?`, name).Scan(&n)
			if n == 0 {
				if _, err := db.Exec(`ALTER TABLE ` + t.table + ` ADD COLUMN ` + col); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
