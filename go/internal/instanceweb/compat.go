package instanceweb

import "openwises/platform/internal/legacybrand"

// Legacy names shared with running Python instances, desktop clients and
// on-disk state. They must stay byte-identical until a coordinated
// cutover switches both sides; every occurrence in Go code goes through
// these constants. (Templates carry further shared names -- CSS classes,
// data attributes, static asset paths, Turnstile callbacks -- because the
// Python static assets read them; see go/fixtures/README.md.)
const (
	// IDE route host label HMAC domain (ide_hosts.host_label).
	legacyIDERouteDomain = legacybrand.IDERouteDomain
	// desktop_profile.build profile_type read by the desktop client (it
	// accepts any "<name>-desktop"; renamed 2026-11-11).
	legacyDesktopProfileType = "openwises-desktop"
	// Desktop client launch URL scheme (openwises://connect since the
	// 2026-11-11 rename; no desktop build with the old scheme shipped).
	legacyDesktopScheme = "openwises"
	// Mail provider id stored in kv mail_provider and its kv/env key prefix.
	// Renamed 2026-11-13: MigrateMailNames moves stored values once at
	// start; the legacy kv keys, provider value, pre-rename PLATFORM_*_MAIL_* env
	// and form fields are still read as a fallback for one release.
	mailProviderID           = "openwises-mail"
	mailProviderPrefix       = "openwises_mail"
	legacyMailProviderID     = legacybrand.MailProviderID
	legacyMailProviderPrefix = legacybrand.MailProviderPrefix
	// Product word branding.chinese_product_text rewrites in source strings
	// (live branding.py: OpenWises -> OpenWises).
	productSourceWord = "OpenWises"
)

// sshHostAlias is the SSH Host alias the portal writes into the users'
// ~/.ssh/config snippet and names in the VS Code Remote-SSH steps. It is a
// product name, not a shared identifier: the Python instance is retired and
// nothing else reads it (owner 2026-11-11: legacy-brand -> openwises).
const sshHostAlias = "openwises"
