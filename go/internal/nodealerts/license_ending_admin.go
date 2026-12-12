package nodealerts

// LICENSE_ENDING (2026-12-04, Hanoi #3): a node's active license binding
// ends within LicenseEndingWarn (or has ended). Admin only. Detail is
// "orphan" when the binding's license has no central_order_licenses row
// (an old pilot order nothing renews; the tier pass now adopts them) or
// "license" otherwise. Since = the entitlement end. Fix: 「续期节点授权」
// on the node detail page (nodeadmin.renew_license).

import "database/sql"

// KindLicenseEnding is the alert kind of an ending node license.
const KindLicenseEnding = "license_ending"

// LicenseEndingWarn is how long before the end the alert starts.
const LicenseEndingWarn int64 = 3 * 86400

// licenseEnding maps instance -> ending binding. A missing table reads
// as none.
func licenseEnding(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT b.instance_id,b.entitlement_end,CASE WHEN EXISTS(SELECT 1 FROM central_order_licenses l WHERE l.license_id=b.license_id) THEN 'license' ELSE 'orphan' END
 FROM license_authority_bindings b WHERE b.status='active' AND b.entitlement_end<?`, now+LicenseEndingWarn)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.first, &f.code) == nil {
			out[iid] = f
		}
	}
	return out
}

// LicenseEndingText is the bilingual alert line (en, zh).
func LicenseEndingText(detail string) (en, zh string) {
	if detail == "orphan" {
		return "The node's license ends soon and is on an old order nothing renews. Renew it on the node page (Node license → Renew).",
			"节点授权即将到期，且挂在不会自动续期的旧订单上。请在节点页「节点授权」→「续期」。"
	}
	return "The node's license ends soon and has not been renewed. Renew it on the node page (Node license → Renew).",
		"节点授权即将到期，尚未续期。请在节点页「节点授权」→「续期」。"
}
