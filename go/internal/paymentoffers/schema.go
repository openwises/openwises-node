package paymentoffers

import (
	"openwises/platform/internal/portal"
	"strings"
)

// Exactly the reviewed post-migration source columns are supported. Extra
// columns would change Python SELECT* canonical bytes and cannot be dropped.
var layout = map[string]string{"id": "TEXT", "product_ref": "TEXT", "name": "TEXT", "amount": "INTEGER", "currency": "TEXT", "kind": "TEXT", "interval": "TEXT", "days": "INTEGER", "max_instances": "INTEGER", "enabled": "INTEGER", "interval_count": "INTEGER"}

func supported(d portal.OperatorOfferData) bool {
	if d.TableType != "table" || d.TableName != "central_payment_offers" || len(d.Columns) != len(layout) {
		return false
	}
	seen := map[string]bool{}
	for _, c := range d.Columns {
		kind, ok := layout[c.Name]
		if !ok || seen[c.Name] || strings.ToUpper(c.Type) != kind {
			return false
		}
		seen[c.Name] = true
		nn, pk := int64(1), int64(0)
		if c.Name == "id" {
			nn = 0
			pk = 1
		}
		if c.NotNull != nn || c.PrimaryKey != pk || c.Hidden != 0 {
			return false
		}
	}
	return true
}
