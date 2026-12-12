package hub

import (
	"database/sql"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/paymentsvc"
)

// PaymentProjector adapts the existing license kernel to the payment service's
// caller-owned transaction. Construction never initializes a schema or opens a
// transaction. The composition explicitly initializes OrderLicenses first.
// Only the central customer Accounts database may be used by this adapter.
type PaymentProjector struct{ orders *OrderLicenses }

func NewPaymentProjector(orders *OrderLicenses) *PaymentProjector {
	return &PaymentProjector{orders: orders}
}

func (p *PaymentProjector) Database() *sql.DB {
	if p == nil || p.orders == nil || p.orders.A == nil {
		return nil
	}
	return p.orders.A.DB()
}

func (p *PaymentProjector) ValidateCheckoutContext(order map[string]any) error {
	if p.Database() == nil {
		return paymentProjectionUnavailable()
	}
	_, err := p.orders.ValidateCheckoutContext(order)
	return err
}

func paymentProjectionUnavailable() error {
	return errors.New("Payment license projection unavailable")
}

func (p *PaymentProjector) requireCustomerTransaction(tx *sql.Tx) error {
	if tx == nil || p.Database() == nil {
		return errors.New("Caller-owned customer transaction required")
	}
	var plane string
	if err := tx.QueryRow(`SELECT scope FROM main.identity_plane WHERE id=1`).Scan(&plane); err != nil || plane != "customer" {
		return errors.New("Customer account plane required")
	}
	return nil
}

// paymentRow keeps driver errors and their possible stored values inside the
// storage boundary. The caller receives only static projection failures.
func paymentRow(tx *sql.Tx, query string, args ...any) (map[string]any, error) {
	row, err := queryMap(tx, query, args...)
	if err != nil {
		return nil, paymentProjectionUnavailable()
	}
	return row, nil
}

func paymentText(row map[string]any, key string) (string, bool) {
	v, ok := row[key].(string)
	return v, ok && v != "" && utf8.ValidString(v)
}

// verifiedPaymentForProjection rechecks the current chain before invoking the
// older kernel. In particular, the kernel's duplicate shortcut alone does not
// recheck a subsequently disabled buyer or a refunded order/receipt.
func (p *PaymentProjector) verifiedPaymentForProjection(tx *sql.Tx, factID string) (map[string]any, map[string]any, error) {
	if !opaqueIDRe.MatchString(factID) {
		return nil, nil, conflict("Verified fact missing")
	}
	fact, err := paymentRow(tx, `SELECT * FROM main.central_payment_facts WHERE id=?`, factID)
	if err != nil {
		return nil, nil, err
	}
	if fact == nil {
		return nil, nil, conflict("Verified fact missing")
	}
	for _, field := range []string{"id", "owner_id", "order_id", "product_ref", "receipt_provider", "receipt_id", "currency", "context_hash"} {
		if _, ok := paymentText(fact, field); !ok {
			return nil, nil, conflict("Invalid frozen payment terms")
		}
	}
	if strField(fact, "id") != factID || !opaqueIDRe.MatchString(strField(fact, "owner_id")) ||
		!opaqueIDRe.MatchString(strField(fact, "order_id")) {
		return nil, nil, conflict("Invalid frozen payment terms")
	}
	order, err := paymentRow(tx, `SELECT * FROM main.central_payment_orders WHERE id=?`, fact["order_id"])
	if err != nil {
		return nil, nil, err
	}
	if order == nil || strField(order, "state") != "verified" {
		return nil, nil, conflict("Verified immutable order/receipt mismatch")
	}
	expected, err := p.orders.ValidateCheckoutContext(order)
	if err != nil || expected != strField(fact, "context_hash") {
		return nil, nil, conflict("Payment context does not match verified fact")
	}
	for _, field := range []string{"owner_id", "product_ref", "currency", "context_hash"} {
		value, ok := paymentText(order, field)
		if !ok || value != strField(fact, field) {
			return nil, nil, conflict("Verified immutable order/receipt mismatch")
		}
	}
	if strField(order, "id") != strField(fact, "order_id") ||
		strField(order, "provider") != strField(fact, "receipt_provider") {
		return nil, nil, conflict("Verified immutable order/receipt mismatch")
	}
	if paymentsvc.IsReservedOrder(strField(order, "id"), strField(order, "owner_id"), strField(order, "product_ref")) {
		return nil, nil, conflict("Platform tier rights use their existing authority")
	}
	for _, field := range []string{"amount", "days", "max_instances"} {
		value, ok := fact[field].(int64)
		frozen, frozenOK := order[field].(int64)
		if !ok || !frozenOK || value != frozen {
			return nil, nil, conflict("Verified immutable order/receipt mismatch")
		}
	}
	receipt, err := paymentRow(tx, `SELECT * FROM main.central_payment_receipts WHERE provider=? AND receipt_id=?`, fact["receipt_provider"], fact["receipt_id"])
	if err != nil {
		return nil, nil, err
	}
	if receipt == nil || strField(receipt, "state") != "verified" ||
		strField(receipt, "provider") != strField(fact, "receipt_provider") ||
		strField(receipt, "receipt_id") != strField(fact, "receipt_id") ||
		strField(receipt, "order_id") != strField(fact, "order_id") ||
		strField(receipt, "currency") != strField(fact, "currency") ||
		strField(receipt, "context_hash") != expected {
		return nil, nil, conflict("Verified immutable order/receipt mismatch")
	}
	for _, field := range []string{"amount", "period_end", "created"} {
		value, ok := fact[field].(int64)
		frozen, frozenOK := receipt[field].(int64)
		if !ok || !frozenOK || value != frozen {
			return nil, nil, conflict("Verified immutable order/receipt mismatch")
		}
	}
	buyer, err := paymentRow(tx, `SELECT role,verified,disabled FROM main.accounts WHERE id=?`, fact["owner_id"])
	if err != nil {
		return nil, nil, err
	}
	verified, verifiedOK := buyer["verified"].(int64)
	disabled, disabledOK := buyer["disabled"].(int64)
	if buyer == nil || strField(buyer, "role") != "buyer" || !verifiedOK || verified != 1 || !disabledOK || disabled != 0 {
		return nil, nil, errors.New("Existing active verified customer required")
	}
	amount, amountOK := fact["amount"].(int64)
	days, daysOK := fact["days"].(int64)
	slots, slotsOK := fact["max_instances"].(int64)
	created, createdOK := fact["created"].(int64)
	periodEnd, periodOK := fact["period_end"].(int64)
	now := p.orders.A.Now()
	if !amountOK || !daysOK || !slotsOK || !createdOK || !periodOK ||
		amount < 1 || amount > 10000000 || days < 1 || days > 3650 || slots < 1 || slots > 100 ||
		created < 0 || now < created || !providers[strField(fact, "receipt_provider")] || !currencies[strField(fact, "currency")] {
		return nil, nil, conflict("Invalid frozen payment terms")
	}
	switch strField(order, "kind") {
	case "once":
		if periodEnd != 0 || created > math.MaxInt64-days*86400 {
			return nil, nil, conflict("Invalid frozen payment terms")
		}
	case "subscription":
		if created > math.MaxInt64-400*86400 || periodEnd <= created || periodEnd > created+400*86400 {
			return nil, nil, conflict("Verified invoice period required")
		}
	default:
		return nil, nil, conflict("Unsupported order kind")
	}
	return fact, order, nil
}

// ProjectInTx creates or reuses the canonical license. The payment service
// persists central_payment_deliveries in this same transaction before COMMIT;
// the adapter deliberately does not acknowledge on the service's behalf.
func (p *PaymentProjector) ProjectInTx(tx *sql.Tx, factID string) (paymentsvc.Projection, error) {
	if err := p.requireCustomerTransaction(tx); err != nil {
		return paymentsvc.Projection{}, err
	}
	fact, _, err := p.verifiedPaymentForProjection(tx, factID)
	if err != nil {
		return paymentsvc.Projection{}, err
	}
	status, license, err := p.orders.ProjectVerifiedPayment(tx, factID)
	if err != nil {
		return paymentsvc.Projection{}, paymentProjectionUnavailable()
	}
	supportEnd := fact["period_end"].(int64)
	if supportEnd == 0 {
		supportEnd = fact["created"].(int64) + fact["days"].(int64)*86400
	}
	if (status != "accepted" && status != "duplicate") || license == nil ||
		license.OrderID != strField(fact, "order_id") || license.OwnerID != strField(fact, "owner_id") ||
		license.ProductRef != strField(fact, "product_ref") || license.ContextHash != strField(fact, "context_hash") ||
		license.MaxInstances != fact["max_instances"].(int64) || license.Revision < 1 || license.EntitlementEnd < supportEnd ||
		(fact["period_end"].(int64) == 0 && license.EntitlementEnd != supportEnd) ||
		!opaqueIDRe.MatchString(license.LicenseID) {
		return paymentsvc.Projection{}, conflict("Delivered license identity mismatch")
	}
	return paymentsvc.Projection{
		Status: status, OrderID: license.OrderID, LicenseID: license.LicenseID,
		OwnerID: license.OwnerID, ProductRef: license.ProductRef,
		MaxInstances: license.MaxInstances, EntitlementEnd: license.EntitlementEnd,
		Revision: license.Revision,
	}, nil
}

// RevokeOrderInTx reduces existing authority for an already established entire
// order terminal state. Partial refunds and historical subscription invoices
// remain service-level manual review and are not permission to revoke an order.
// The result counts bindings newly changed from active to revoked, not licenses.
// Buyer disability does not obstruct this reduction of authority.
func (p *PaymentProjector) RevokeOrderInTx(tx *sql.Tx, orderID, reason string) (int64, error) {
	if err := p.requireCustomerTransaction(tx); err != nil {
		return 0, err
	}
	if !opaqueIDRe.MatchString(orderID) || strings.TrimSpace(reason) == "" || len(reason) > 200 || !utf8.ValidString(reason) {
		return 0, errors.New("Explicit order revocation reason required")
	}
	order, err := paymentRow(tx, `SELECT * FROM main.central_payment_orders WHERE id=?`, orderID)
	if err != nil {
		return 0, err
	}
	if order == nil {
		return 0, conflict("Unknown order")
	}
	if paymentsvc.IsReservedOrder(strField(order, "id"), strField(order, "owner_id"), strField(order, "product_ref")) {
		return 0, conflict("Platform tier rights use their existing authority")
	}
	switch strField(order, "state") {
	case "refunded", "disputed_lost", "canceled_admin":
	default:
		return 0, conflict("Terminal whole-order decision required")
	}
	expected, err := p.orders.ValidateCheckoutContext(order)
	if err != nil {
		return 0, conflict("Frozen merchant context invalid")
	}
	owner := strField(order, "owner_id")
	product := strField(order, "product_ref")
	if !opaqueIDRe.MatchString(owner) || product == "" {
		return 0, conflict("Order license identity mismatch")
	}
	license, err := paymentRow(tx, `SELECT * FROM main.central_order_licenses WHERE order_id=?`, orderID)
	if err != nil {
		return 0, err
	}
	bindings, err := queryMaps(tx, `SELECT instance_id,owner_id,order_id,license_id,revision,entitlement_end,status FROM main.license_authority_bindings WHERE order_id=? ORDER BY instance_id LIMIT 101`, orderID)
	if err != nil {
		return 0, paymentProjectionUnavailable()
	}
	if license == nil {
		if len(bindings) != 0 {
			return 0, conflict("Order license identity mismatch")
		}
		return 0, nil
	}
	licenseID := strField(license, "license_id")
	revision, revisionOK := license["revision"].(int64)
	end, endOK := license["entitlement_end"].(int64)
	slots, slotsOK := license["max_instances"].(int64)
	now := p.orders.A.Now()
	if !opaqueIDRe.MatchString(licenseID) || strField(license, "owner_id") != owner ||
		strField(license, "product_ref") != product || strField(license, "context_hash") != expected ||
		!revisionOK || revision < 1 || !endOK || end < 0 || !slotsOK || slots < 1 || slots > 100 || len(bindings) > 100 ||
		now < 0 || (end > now && revision == math.MaxInt64) {
		return 0, conflict("Order license identity mismatch")
	}
	// Validate the complete affected set before reducing any row. Never rewrite
	// a foreign owner/license just because its order_id happens to match.
	for _, binding := range bindings {
		rev, revOK := binding["revision"].(int64)
		until, untilOK := binding["entitlement_end"].(int64)
		state := strField(binding, "status")
		if !opaqueIDRe.MatchString(strField(binding, "instance_id")) ||
			strField(binding, "owner_id") != owner || strField(binding, "order_id") != orderID ||
			strField(binding, "license_id") != licenseID || !revOK || rev < 0 || !untilOK || until < 0 ||
			(state != "active" && state != "revoked" && state != "expired") || (state == "active" && rev == math.MaxInt64) {
			return 0, conflict("Order binding identity mismatch")
		}
	}
	if end > now {
		res, err := tx.Exec(`UPDATE main.central_order_licenses SET entitlement_end=?,revision=revision+1 WHERE order_id=? AND owner_id=? AND license_id=? AND revision=? AND entitlement_end=?`, now, orderID, owner, licenseID, revision, end)
		if err != nil {
			return 0, paymentProjectionUnavailable()
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return 0, conflict("License revision conflict")
		}
	}
	var revoked int64
	for _, binding := range bindings {
		if strField(binding, "status") != "active" {
			continue
		}
		until := binding["entitlement_end"].(int64)
		if until > now {
			until = now
		}
		res, err := tx.Exec(`UPDATE main.license_authority_bindings SET status='revoked',entitlement_end=?,revision=revision+1 WHERE instance_id=? AND owner_id=? AND order_id=? AND license_id=? AND revision=? AND status='active'`, until, binding["instance_id"], owner, orderID, licenseID, binding["revision"])
		if err != nil {
			return 0, paymentProjectionUnavailable()
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return 0, conflict("Binding revision conflict")
		}
		revoked++
	}
	return revoked, nil
}

var _ paymentsvc.TxProjector = (*PaymentProjector)(nil)
