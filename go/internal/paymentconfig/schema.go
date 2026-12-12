package paymentconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
)

type layout struct {
	Columns, Integers, Primary []string
	Unique                     [][]string
}

// Exact reviewed a7 metadata contract, not executable DDL or an initializer.
const metadataJSON = `{"operator_sale_orders":{"Columns":["id","buyer_id","purchase_ref","operator_id","instance_id","local_user_id","binding_id","binding_revision","plan_revision","pricing_revision","amount_minor","currency","contract","contract_hash","state","created","checkout_expires"],"Integers":["binding_revision","amount_minor","created","checkout_expires"],"Primary":["id"],"Unique":[["buyer_id","purchase_ref"]]},"operator_sale_checkouts":{"Columns":["order_id","provider","merchant_profile","environment","context_hash","provider_ref","checkout_url","state","created","updated"],"Integers":["created","updated"],"Primary":["order_id"],"Unique":[]},"operator_sale_receipts":{"Columns":["provider","receipt_id","order_id","amount_minor","currency","state","review_reason","created"],"Integers":["amount_minor","created"],"Primary":["provider","receipt_id"],"Unique":[["order_id"]]},"operator_cash_transactions":{"Columns":["id","kind","reference","currency","created"],"Integers":["created"],"Primary":["id"],"Unique":[]},"operator_cash_entries":{"Columns":["id","transaction_id","account","bucket","delta_minor"],"Integers":["id","delta_minor"],"Primary":["id"],"Unique":[["transaction_id","account","bucket"]]},"operator_entitlement_outbox":{"Columns":["id","order_id","receipt_provider","receipt_id","instance_id","local_user_id","binding_id","binding_revision","contract_hash","payload","state","created"],"Integers":["binding_revision","created"],"Primary":["id"],"Unique":[["order_id"]]},"operator_collection_reconciliations":{"Columns":["order_id","merchant_profile","environment","charge_id","balance_id","amount_minor","fee_minor","net_minor","platform_fee_minor","operator_net_minor","available_on","provider_status","state","review_reason","allocated","created","updated"],"Integers":["amount_minor","fee_minor","net_minor","platform_fee_minor","operator_net_minor","available_on","allocated","created","updated"],"Primary":["order_id"],"Unique":[["merchant_profile","environment","balance_id"]]},"operator_collection_observations":{"Columns":["id","order_id","facts","created"],"Integers":["created"],"Primary":["id"],"Unique":[]},"operator_grant_deliveries":{"Columns":["grant_id","order_id","payload","payload_hash","state","application_ref","attempts","created","updated"],"Integers":["attempts","created","updated"],"Primary":["grant_id"],"Unique":[["order_id"]]}}`

func metadata() map[string]layout {
	v := map[string]layout{}
	if json.Unmarshal([]byte(metadataJSON), &v) != nil {
		panic("invalid static payment metadata")
	}
	return v
}
func schemaUnavailable() error { return failure("Operator payment schema is unavailable") }
func quote(v string) string    { return `"` + strings.ReplaceAll(v, `"`, `""`) + `"` }
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func sameStrings(a, b []string) bool { return reflect.DeepEqual(a, b) }

type column struct {
	cid       int
	name, typ string
	nn        int
	def       any
	pk        int
}

// RequireMoneySchema reads metadata on the supplied real caller connection.
// It recognizes only the existing reviewed tables and never runs DDL.
func RequireMoneySchema(ctx context.Context, c *sql.Conn) ([]string, error) {
	if c == nil {
		return nil, schemaUnavailable()
	}
	models := metadata()
	place := []string{}
	args := []any{}
	for name := range models {
		place = append(place, "?")
		args = append(args, name)
	}
	rows, e := c.QueryContext(ctx, `SELECT name,type,sql FROM main.sqlite_master WHERE lower(name) IN (`+strings.Join(place, ",")+`)`, args...)
	if e != nil {
		return nil, schemaUnavailable()
	}
	type record struct {
		name, typ string
		sql       sql.NullString
	}
	catalog := map[string]record{}
	for rows.Next() {
		var r record
		if rows.Scan(&r.name, &r.typ, &r.sql) != nil {
			rows.Close()
			return nil, schemaUnavailable()
		}
		catalog[r.name] = r
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, schemaUnavailable()
	}
	if len(catalog) == 0 {
		return []string{}, nil
	}
	optional := map[string]bool{"operator_collection_reconciliations": true, "operator_collection_observations": true, "operator_grant_deliveries": true}
	for name := range models {
		if !optional[name] {
			if _, ok := catalog[name]; !ok {
				return nil, schemaUnavailable()
			}
		}
	}
	_, rec := catalog["operator_collection_reconciliations"]
	_, obs := catalog["operator_collection_observations"]
	if rec != obs {
		return nil, schemaUnavailable()
	}
	names := []string{}
	for name, r := range catalog {
		model, known := models[name]
		if !known || r.typ != "table" {
			return nil, schemaUnavailable()
		}
		names = append(names, name)
		cr, e := c.QueryContext(ctx, `PRAGMA main.table_info(`+quote(name)+`)`)
		if e != nil {
			return nil, schemaUnavailable()
		}
		columns := []column{}
		for cr.Next() {
			var v column
			if cr.Scan(&v.cid, &v.name, &v.typ, &v.nn, &v.def, &v.pk) != nil {
				cr.Close()
				return nil, schemaUnavailable()
			}
			columns = append(columns, v)
		}
		e = cr.Err()
		cr.Close()
		if e != nil || len(columns) != len(model.Columns) {
			return nil, schemaUnavailable()
		}
		pkColumns := []column{}
		for i, col := range columns {
			typ := "TEXT"
			if contains(model.Integers, col.name) {
				typ = "INTEGER"
			}
			null := 1
			if len(model.Primary) == 1 && col.name == model.Primary[0] {
				null = 0
			}
			if col.name != model.Columns[i] || strings.ToUpper(col.typ) != typ || col.nn != null {
				return nil, schemaUnavailable()
			}
			if col.pk != 0 {
				pkColumns = append(pkColumns, col)
			}
		}
		sort.Slice(pkColumns, func(i, j int) bool { return pkColumns[i].pk < pkColumns[j].pk })
		pk := []string{}
		for _, v := range pkColumns {
			pk = append(pk, v.name)
		}
		if !sameStrings(pk, model.Primary) {
			return nil, schemaUnavailable()
		}
		ix, e := c.QueryContext(ctx, `PRAGMA main.index_list(`+quote(name)+`)`)
		if e != nil {
			return nil, schemaUnavailable()
		}
		type index struct {
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		}
		indexes := []index{}
		for ix.Next() {
			var v index
			if ix.Scan(&v.seq, &v.name, &v.unique, &v.origin, &v.partial) != nil {
				ix.Close()
				return nil, schemaUnavailable()
			}
			indexes = append(indexes, v)
		}
		e = ix.Err()
		ix.Close()
		if e != nil {
			return nil, schemaUnavailable()
		}
		actualUnique := [][]string{}
		for _, v := range indexes {
			if v.unique == 0 {
				continue
			}
			if v.partial != 0 {
				return nil, schemaUnavailable()
			}
			info, e := c.QueryContext(ctx, `PRAGMA main.index_info(`+quote(v.name)+`)`)
			if e != nil {
				return nil, schemaUnavailable()
			}
			key := []string{}
			for info.Next() {
				var seq, cid int
				var n sql.NullString
				if info.Scan(&seq, &cid, &n) != nil || !n.Valid {
					info.Close()
					return nil, schemaUnavailable()
				}
				key = append(key, n.String)
			}
			e = info.Err()
			info.Close()
			if e != nil {
				return nil, schemaUnavailable()
			}
			allowed := sameStrings(key, model.Primary)
			for _, u := range model.Unique {
				if sameStrings(key, u) {
					allowed = true
				}
			}
			if !allowed {
				return nil, schemaUnavailable()
			}
			actualUnique = append(actualUnique, key)
		}
		for _, wanted := range model.Unique {
			found := false
			for _, actual := range actualUnique {
				if sameStrings(wanted, actual) {
					found = true
				}
			}
			if !found {
				return nil, schemaUnavailable()
			}
		}
		if name == "operator_cash_entries" {
			norm := strings.Join(strings.Fields(strings.ToLower(r.sql.String)), "")
			if !strings.Contains(norm, "check(typeof(delta_minor)='integer')") {
				return nil, schemaUnavailable()
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

// RequireRotationSafe is a read-only proof, never a configuration mutation or
// permission to rotate a merchant. Successful delivery is not financial closure.
func RequireRotationSafe(ctx context.Context, c *sql.Conn) error {
	names, e := RequireMoneySchema(ctx, c)
	if e != nil {
		return failure("Resolve operator payment exposure or schema before changing merchant context")
	}
	for _, name := range names {
		query := `SELECT 1 FROM main.` + quote(name) + ` LIMIT 1`
		if name == "operator_sale_orders" {
			query = `SELECT 1 FROM main.operator_sale_orders WHERE state IS NOT 'draft' LIMIT 1`
		}
		var one int
		e = c.QueryRowContext(ctx, query).Scan(&one)
		if e == nil || e != sql.ErrNoRows {
			return failure("Resolve operator payment exposure or schema before changing merchant context")
		}
	}
	return nil
}
