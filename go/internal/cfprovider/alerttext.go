package cfprovider

import (
	"strings"
)

// PermissionLabel is the Cloudflare dashboard wording of a required
// permission code.
func PermissionLabel(code string) string {
	switch code {
	case PermTunnelEdit:
		return "Account · Cloudflare Tunnel · Edit"
	case PermDNSEdit:
		return "Zone · DNS · Edit"
	case PermSSLEdit:
		return "Zone · SSL and Certificates · Edit"
	case PermZoneRead:
		return "Zone · Zone · Read"
	}
	return code
}

// ParseAlertDetail splits a runtime alert detail
// (<problem>[:<perm>,...][;expires=YYYY-MM-DD]) into its parts.
func ParseAlertDetail(detail string) (problem string, perms []string, expires string) {
	head, tail, _ := strings.Cut(detail, ";")
	if strings.HasPrefix(tail, "expires=") {
		expires = strings.TrimPrefix(tail, "expires=")
	}
	problem, list, ok := strings.Cut(head, ":")
	if ok && list != "" {
		perms = strings.Split(list, ",")
	}
	return problem, perms, expires
}

// DescribeAlert is the bilingual admin text of a cloudflare_scope
// runtime alert detail (admin pages and the admin mail).
func DescribeAlert(detail string) (en, zh string) {
	problem, perms, expires := ParseAlertDetail(detail)
	const fixEN = " Create a Cloudflare API token with Account · Cloudflare Tunnel · Edit, Zone · DNS · Edit, Zone · SSL and Certificates · Edit and Zone · Zone · Read on the configured account and zone, write it to the runtime cloudflare-token file and restart the customer and worker services. This alert stays open until a check succeeds."
	const fixZH = "请在 Cloudflare 为配置的账号和区域创建包含 Account · Cloudflare Tunnel · Edit、Zone · DNS · Edit、Zone · SSL and Certificates · Edit、Zone · Zone · Read 权限的 API 令牌，写入运行目录的 cloudflare-token 文件，然后重启 customer 和 worker 服务。检查通过前此告警一直保留。"
	const impactEN = " Automatic tunnel/DNS publication and scheduler cleanups fail until this is fixed."
	const impactZH = "修复前，隧道/DNS 自动发布和调度清理都会失败。"
	expEN, expZH := "", ""
	if expires != "" {
		expEN = " Token expiry: " + expires + "."
		expZH = "令牌到期日：" + expires + "。"
	}
	switch problem {
	case TokenInvalid:
		return "Cloudflare rejects the configured API token (Invalid API Token or Too many authentication failures: expired, deleted, rolled or mistyped)." + impactEN + fixEN,
			"Cloudflare 拒绝当前 API 令牌（Invalid API Token 或 Too many authentication failures：已过期、已删除、已轮换或填写错误）。" + impactZH + fixZH
	case TokenExpired:
		return "The Cloudflare API token has expired." + expEN + impactEN + fixEN,
			"Cloudflare API 令牌已过期。" + expZH + impactZH + fixZH
	case TokenInactive:
		return "The Cloudflare API token is not active (disabled, or not valid yet)." + expEN + impactEN + fixEN,
			"Cloudflare API 令牌未处于启用状态（已停用或尚未生效）。" + expZH + impactZH + fixZH
	case TokenPermissionMissing:
		labels := make([]string, 0, len(perms))
		for _, p := range perms {
			labels = append(labels, PermissionLabel(p))
		}
		list := strings.Join(labels, ", ")
		return "The Cloudflare API token is missing required permissions: " + list + "." + expEN + impactEN + fixEN,
			"Cloudflare API 令牌缺少必需权限：" + strings.Join(labels, "、") + "。" + expZH + impactZH + fixZH
	case "token_expiring":
		return "The Cloudflare API token expires on " + expires + " (within 14 days). Roll or replace it before then, write the new token to the runtime cloudflare-token file and restart the customer and worker services; otherwise automatic publication and scheduler cleanups stop on that day.",
			"Cloudflare API 令牌将于 " + expires + " 到期（不足 14 天）。请在到期前轮换或更换令牌，写入运行目录的 cloudflare-token 文件并重启 customer 和 worker 服务；否则到期当天起自动发布和调度清理将停止。"
	case TokenCheckFailing:
		return "The Cloudflare token check has had no answer 3 times in a row (Cloudflare unreachable, rate limiting or server errors), so the token cannot be confirmed and automatic tunnel/DNS publication may be failing too. Check the worker log lines starting with \"cloudflare:\" and the token in the Cloudflare dashboard; if it was rejected, replace it and restart the customer and worker services. This alert clears when a check succeeds.",
			"Cloudflare 令牌检查已连续 3 次没有结果（Cloudflare 无法访问、限流或服务器错误），无法确认令牌是否有效，隧道/DNS 自动发布也可能在失败。请查看 worker 日志中以 \"cloudflare:\" 开头的行，并在 Cloudflare 后台检查令牌；如已被拒绝请更换，然后重启 customer 和 worker 服务。检查通过后此告警自动关闭。"
	case "restart_required":
		return "The Cloudflare API token passes the check now, but automatic publication was disabled when the service started with a failing token. Restart the customer and worker services to re-enable it." + expEN,
			"Cloudflare API 令牌现在检查通过，但服务启动时令牌校验失败，自动发布已停用。请重启 customer 和 worker 服务以恢复。" + expZH
	}
	return "Cloudflare token scope check failed: the configured token cannot read the configured account/zone, so automatic publication is disabled. Replace it with a token for the configured account and restart the service.",
		"Cloudflare 令牌范围校验失败：当前令牌无法读取配置的账号/区域，自动发布已停用。请更换为该账号的令牌后重启服务。"
}
