package nodealerts

// DEVICE_EXPIRING (2026-12-04, Hanoi #3): the identity device of a node
// with an active license binding expires within DeviceExpiringWarn (or
// has expired) while not revoked. Admin only. Since = the device expiry.
// A lapsed device makes the centre refuse every node call although the
// binding is current. Fix: 「续期节点授权」 on the node detail page
// (nodeadmin.renew_license), which now renews the device too.

import "database/sql"

// KindDeviceExpiring is the alert kind of an expiring node device.
const KindDeviceExpiring = "device_expiring"

// DeviceExpiringWarn is how long before the expiry the alert starts.
const DeviceExpiringWarn int64 = 3 * 86400

// deviceExpiring maps instance -> earliest expiring live device of an
// actively bound node. Missing tables read as none.
func deviceExpiring(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT r.instance_id,MIN(d.expires_at) FROM instance_registrations r JOIN instance_identity_devices d ON d.id=r.device_id
 JOIN license_authority_bindings b ON b.instance_id=r.instance_id AND b.status='active'
 WHERE d.revoked_at IS NULL AND d.expires_at<? GROUP BY r.instance_id`, now+DeviceExpiringWarn)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.first) == nil {
			f.code = "device"
			out[iid] = f
		}
	}
	return out
}

// DeviceExpiringText is the bilingual alert line (en, zh).
func DeviceExpiringText() (en, zh string) {
	return "The node's sign-in device expires soon; after that every node call is refused. Renew it on the node page (Node license → Renew).",
		"节点的登录设备即将到期，到期后节点的所有请求都会被拒绝。请在节点页「节点授权」→「续期」。"
}
