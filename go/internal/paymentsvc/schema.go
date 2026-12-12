package paymentsvc

import (
	"database/sql"
	"strings"
)

// Initialize is explicit and local to the existing customer database. Existing
// frozen context columns are never defaulted into trusted historical evidence.
func (s *PersistentService) Initialize() error {
	return s.tx(true, func(tx *sql.Tx) error {
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS central_payment_offers(id TEXT PRIMARY KEY,product_ref TEXT NOT NULL,name TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,kind TEXT NOT NULL,interval TEXT NOT NULL,days INTEGER NOT NULL,max_instances INTEGER NOT NULL,enabled INTEGER NOT NULL,interval_count INTEGER NOT NULL DEFAULT 1)`,
			`CREATE TABLE IF NOT EXISTS central_payment_orders(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,offer_id TEXT NOT NULL,product_ref TEXT NOT NULL,plan_name TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,kind TEXT NOT NULL,interval TEXT NOT NULL,days INTEGER NOT NULL,max_instances INTEGER NOT NULL,provider TEXT NOT NULL,provider_ref TEXT NOT NULL DEFAULT '',checkout_url TEXT NOT NULL DEFAULT '',state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,provider_account TEXT NOT NULL,environment TEXT NOT NULL,offer_revision TEXT NOT NULL,context_hash TEXT NOT NULL,interval_count INTEGER NOT NULL DEFAULT 1)`,
			`CREATE TABLE IF NOT EXISTS central_payment_receipts(provider TEXT NOT NULL,receipt_id TEXT NOT NULL,order_id TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,period_end INTEGER NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,context_hash TEXT NOT NULL,PRIMARY KEY(provider,receipt_id))`,
			`CREATE TABLE IF NOT EXISTS central_payment_subscriptions(id TEXT PRIMARY KEY,order_id TEXT NOT NULL,owner_id TEXT NOT NULL,customer_id TEXT NOT NULL,state TEXT NOT NULL,cancel_at_period_end INTEGER NOT NULL,updated INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS central_payment_facts(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,product_ref TEXT NOT NULL,receipt_provider TEXT NOT NULL,receipt_id TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,period_end INTEGER NOT NULL,days INTEGER NOT NULL,max_instances INTEGER NOT NULL,created INTEGER NOT NULL,context_hash TEXT NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS central_payment_deliveries(fact_id TEXT PRIMARY KEY,license_id TEXT NOT NULL,delivered INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS central_payment_audit(id TEXT PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,created INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS central_payment_reviews(order_id TEXT PRIMARY KEY,reason TEXT NOT NULL,state TEXT NOT NULL,updated INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS central_payment_refund_attempts(id TEXT PRIMARY KEY,order_id TEXT NOT NULL,receipt_id TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,state TEXT NOT NULL,provider_ref TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,updated INTEGER NOT NULL,UNIQUE(order_id,receipt_id))`,
			`CREATE INDEX IF NOT EXISTS central_payment_orders_owner ON central_payment_orders(owner_id,created,id)`,
			`CREATE INDEX IF NOT EXISTS central_payment_facts_pending ON central_payment_facts(created,id)`,
		} {
			if _, e := tx.Exec(q); e != nil {
				return ErrStorage
			}
		}
		// Refuse an incomplete old candidate. Root owns any reviewed migration;
		// silently backfilling context would convert unknown terms into authority.
		for _, q := range []string{
			`SELECT provider_account,environment,offer_revision,context_hash,interval_count FROM central_payment_orders LIMIT 0`,
			`SELECT context_hash FROM central_payment_receipts LIMIT 0`,
			`SELECT context_hash FROM central_payment_facts LIMIT 0`,
			`SELECT interval_count FROM central_payment_offers LIMIT 0`,
		} {
			r, e := tx.Query(q)
			if e != nil {
				return paymentError("Payment schema requires reviewed migration")
			}
			r.Close()
		}
		for table, keys := range map[string][][]string{
			"central_payment_offers": {{"id"}}, "central_payment_orders": {{"id"}},
			"central_payment_receipts": {{"provider", "receipt_id"}}, "central_payment_subscriptions": {{"id"}},
			"central_payment_facts": {{"id"}}, "central_payment_deliveries": {{"fact_id"}},
			"central_payment_audit": {{"id"}}, "central_payment_reviews": {{"order_id"}},
			"central_payment_refund_attempts": {{"id"}, {"order_id", "receipt_id"}},
		} {
			if e := verifyUniqueKeys(tx, table, keys); e != nil {
				return e
			}
		}
		return nil
	})
}

func verifyUniqueKeys(tx *sql.Tx, table string, required [][]string) error {
	kind, e := row(tx, `SELECT type FROM main.sqlite_master WHERE name=?`, table)
	if e != nil || kind == nil || text(kind, "type") != "table" {
		return paymentError("Payment schema requires reviewed migration")
	}
	indexes, e := rows(tx, "PRAGMA main.index_list('"+table+"')")
	if e != nil || len(indexes) > 64 {
		return paymentError("Payment schema requires reviewed migration")
	}
	found := map[string]bool{}
	for _, index := range indexes {
		unique, _ := number(index, "unique")
		partial, _ := number(index, "partial")
		if unique != 1 || partial != 0 {
			continue
		}
		name := text(index, "name")
		if name == "" || len(name) > 256 {
			return paymentError("Payment schema requires reviewed migration")
		}
		cols, e := rows(tx, "PRAGMA main.index_info('"+strings.ReplaceAll(name, "'", "''")+"')")
		if e != nil || len(cols) > 16 {
			return paymentError("Payment schema requires reviewed migration")
		}
		names := []string{}
		for _, col := range cols {
			names = append(names, text(col, "name"))
		}
		found[strings.Join(names, "\x00")] = true
	}
	for _, keys := range required {
		if !found[strings.Join(keys, "\x00")] {
			return paymentError("Payment schema requires reviewed migration")
		}
	}
	return nil
}
