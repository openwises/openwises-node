package instanceweb

// Node hostname move (n<cc><hex> -> ows<hex>, owner 2026-11-13): state
// the instance keys by its public origin follows the node to its new name,
// so a move needs no hand edits.

import (
	"bytes"
	"context"
	"log"
	"net/url"
	"strings"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodeidentity"
)

// HostMovedFrom reports whether oldOrigin -> newOrigin is the one allowed
// node hostname move (https origins, no port, same zone and hex).
func HostMovedFrom(oldOrigin, newOrigin string) bool {
	ou, e1 := url.Parse(strings.TrimRight(oldOrigin, "/"))
	nu, e2 := url.Parse(strings.TrimRight(newOrigin, "/"))
	if e1 != nil || e2 != nil || ou.Scheme != "https" || nu.Scheme != "https" || ou.Port() != "" || nu.Port() != "" ||
		(ou.Path != "" || nu.Path != "") {
		return false
	}
	nh := nu.Hostname()
	i := strings.Index(nh, ".")
	if i < 0 {
		return false
	}
	return connectivity.HostnameMove(ou.Hostname(), nh, nh[i+1:])
}

// MoveOrigin returns a function that maps an origin (or URL) on a
// pre-move name of newOrigin to the same URL on newOrigin and leaves
// everything else unchanged.
func MoveOrigin(newOrigin string) func(string) string {
	newOrigin = strings.TrimRight(newOrigin, "/")
	return func(s string) string {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return s
		}
		if !HostMovedFrom(u.Scheme+"://"+u.Host, newOrigin) {
			return s
		}
		return newOrigin + strings.TrimPrefix(s, u.Scheme+"://"+u.Host)
	}
}

// carryDesktopPolicy copies the desktop site policy of the node's pre-move
// origin to origin when origin has no row yet (store.Initialize would
// otherwise add a default "off" row and desktop connections would stop
// after the move). Audited as desktop.site_policy_carried.
func carryDesktopPolicy(store *identity.Store, origin, siteID string, now int64) error {
	return store.WithConn(func(c *identity.Conn) error {
		if err := c.ExecuteScript(store.SQL(identity.GrantSchema)); err != nil {
			return err
		}
		cur, err := c.QueryRow(store.SQL("SELECT allowed FROM desktop_site_policy WHERE issuer=? AND site_id=?"), origin, siteID)
		if err != nil || cur != nil {
			return err
		}
		rows, err := c.Query(store.SQL("SELECT issuer,allowed FROM desktop_site_policy WHERE site_id=? ORDER BY updated_at DESC"), siteID)
		if err != nil {
			return err
		}
		for _, r := range rows {
			old := r.Str("issuer")
			if !HostMovedFrom(old, origin) {
				continue
			}
			if _, err := c.Exec(store.SQL("INSERT INTO desktop_site_policy VALUES(?,?,?,?) ON CONFLICT(issuer,site_id) DO NOTHING"),
				origin, siteID, r.Int("allowed"), now); err != nil {
				return err
			}
			return deskAudit(c, "system:hostname-move", "desktop.site_policy_carried", old+" -> "+origin, now)
		}
		return nil
	})
}

// CarryHostMove runs the startup part of a node hostname move: the desktop
// site policy and the IDE Codex profile follow the node to its current
// origin. Errors are logged; the web starts either way.
func CarryHostMove(ctx context.Context, a *App) {
	if err := carryCodexProfile(ctx, a); err != nil {
		log.Printf("instance: hostname move: IDE Codex profile: %v", err)
	}
	if !a.deskEnabled() {
		return
	}
	if _, err := a.deskContext(true); err != nil && !deskUnconfigured(err) {
		log.Printf("instance: hostname move: desktop site policy: %v", err)
	}
}

// carryCodexProfile rewrites the gateway_url the encrypted IDE Codex
// profile (kv ide_codex_profile) was saved for when it names the node's
// pre-move origin: the profile only applies to the gateway URL it names,
// so after a move every IDE start reported Codex "not_ready". Audited as
// ide.codex.preferences.
func carryCodexProfile(ctx context.Context, a *App) error {
	raw, ok, err := a.Store.KVGet(ctx, "ide_codex_profile")
	if err != nil || !ok || raw == "" {
		return err
	}
	v, err := parsePyJSON([]byte(raw))
	if err != nil {
		return nil
	}
	m, isMap := v.(*OMap)
	if !isMap {
		return nil
	}
	gw, ok := m.Value("gateway_url").(string)
	if !ok {
		return nil
	}
	want, err := gatewaybaseurl.Normalize(a.Settings.GatewayPublicURL, false)
	if err != nil || gw == want || MoveOrigin(a.Settings.BaseURL)(gw) != want {
		return nil
	}
	m.Set("gateway_url", want)
	var b bytes.Buffer
	if err := (pyEncoder{ascii: true, sep: ", ", kv: ": "}).encode(&b, m); err != nil {
		return err
	}
	blob, err := a.Store.Encrypt(b.String())
	if err != nil {
		return err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE kv_store SET value=?,updated_at=? WHERE key=?",
		blob, a.nowUnix(), "ide_codex_profile"); err != nil {
		return err
	}
	return a.audit(ctx, nil, "system:hostname-move", "ide.codex.preferences", "",
		"gateway address carried to the node's new hostname; no credentials or model request")
}
