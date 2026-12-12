package instanceweb

import (
	"net/http"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeidentity"
)

// Legacy desktop-protocol names shared with running Python instances and
// the shipped desktop client. They are wire/disk identifiers, not product
// names, and must stay byte-identical until a coordinated cutover; every
// occurrence in the desk_* Go code goes through these constants.
const (
	// Browser cookie (path /portal) that carries a signed pending
	// authorization request across the portal login
	// (desktop_pairing_routes.PENDING).
	deskPendingCookie = "openwises_desktop_pending"
	// Name used before the 2026-11-11 rename; still read (and cleared) for
	// one release so a pairing started before the update can finish.
	deskPendingCookieOld = legacybrand.DesktopPendingCookie
	// Suffix of the exported connection-settings file name
	// (desktop_profile.download_filename). Only a download name: the
	// desktop client does not read it (owner 2026-11-11: .openwises.json).
	deskProfileFileSuffix = ".openwises.json"
	// OAuth client ID and reverse-domain callback of the desktop profile
	// (desktop_protocol.CLIENT_ID / CALLBACK; owned by internal/identity).
	deskClientID = identity.ClientID
	deskCallback = identity.Callback
)

// deskPendingCookieValue returns the pending-pairing cookie and its name,
// preferring the current name over the pre-rename one.
func deskPendingCookieValue(r *http.Request) (name, value string) {
	for _, n := range []string{deskPendingCookie, deskPendingCookieOld} {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			return n, c.Value
		}
	}
	return "", ""
}
