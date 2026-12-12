package connectivity

// pending_grant.go — owner rebind, the window before the rebind is applied
// (node 1.0.19, spec docs/node-owner-rebind-spec.md §5). An admin transfer
// moves the node's device to the new owner on the centre at once, so the
// next refresh returns a grant whose subject is the NEW owner while this
// agent still holds the old binding. With AgentCredentials.PendingGrant on
// (the running agent) that grant is not discarded: Tokens keeps it as
//
//	"pending_grant":{"subject","access","refresh","access_expires_at","since"}
//
// in the credentials record (phase ready), and only the node-config
// exchange uses it (that is how the rebind token arrives: the centre sends
// it only to a request authenticated as the new owner). Heartbeats are
// skipped meanwhile (ErrRebindPending: the node stays on its lease, offline
// grace). The owner rebind adopts the grant (agent/owner_rebind.go); without
// a rebind it is dropped after PendingGrantMaxAge and the record behaves as
// before (the next refresh fails, binding_changed). Tokens are never logged.

import (
	"context"
	"errors"
	"fmt"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// PendingGrantMaxAge bounds how long a foreign-subject grant is kept
// (seconds): the rebind token's 7 days plus a day.
const PendingGrantMaxAge = 8 * 86400

// ErrRebindPending: a heartbeat is skipped while a foreign-subject grant
// waits for its owner rebind.
var ErrRebindPending = errors.New("owner rebind pending")

// PendingGrant is the kept grant.
type PendingGrant struct {
	Subject, Access, Refresh string
	AccessExpiresAt, Since   int64
}

// PendingGrantOf reads the record's kept grant (ok false = none or malformed).
func PendingGrantOf(rec *Record) (PendingGrant, bool) {
	v, present := rec.Get("pending_grant")
	r, isRec := v.(*Record)
	if !present || !isRec || !keysExactly(r, []string{"access", "access_expires_at", "refresh", "since", "subject"}) {
		return PendingGrant{}, false
	}
	var g PendingGrant
	var ok [5]bool
	g.Subject, ok[0] = r.Str("subject")
	g.Access, ok[1] = r.Str("access")
	g.Refresh, ok[2] = r.Str("refresh")
	g.AccessExpiresAt, ok[3] = r.Int("access_expires_at")
	g.Since, ok[4] = r.Int("since")
	for _, b := range ok {
		if !b {
			return PendingGrant{}, false
		}
	}
	if !licensing.Identifier(g.Subject) || !accessTokenPattern.MatchString(g.Access) || !refreshTokenPattern.MatchString(g.Refresh) {
		return PendingGrant{}, false
	}
	return g, true
}

func setPendingGrant(rec *Record, g PendingGrant) {
	r := NewRecord()
	r.Set("subject", g.Subject)
	r.Set("access", g.Access)
	r.Set("refresh", g.Refresh)
	r.Set("access_expires_at", g.AccessExpiresAt)
	r.Set("since", g.Since)
	rec.Set("pending_grant", r)
}

// grantFields checks a token grant's shape and everything but the subject
// (Tokens' rules: key set, origin, site, DPoP, heartbeat scope, 5-minute
// expiry window, token formats).
func (c *AgentCredentials) grantFields(value *Record) (subject, access, refresh string, expiresAt int64, err error) {
	expected := map[string]bool{
		"site": true, "site_id": true, "subject": true, "token_type": true,
		"access_token": true, "refresh_token": true, "expires_at": true, "scope": true,
	}
	if len(value.Keys()) != len(expected) {
		return "", "", "", 0, fmt.Errorf("%w: token grant shape required", ErrCredentials)
	}
	for _, k := range value.Keys() {
		if !expected[k] {
			return "", "", "", 0, fmt.Errorf("%w: token grant shape required", ErrCredentials)
		}
	}
	site, _ := value.Str("site")
	siteID, _ := value.Str("site_id")
	subject, _ = value.Str("subject")
	tokenType, _ := value.Str("token_type")
	access, _ = value.Str("access_token")
	refresh, _ = value.Str("refresh_token")
	expiresAt, okExp := value.Int("expires_at")
	scopeRaw, _ := value.Get("scope")
	scope, scopeOK := scopeRaw.([]any)
	nowMs := int64(c.Clock() * 1000)
	if site != c.Origin || siteID != c.SiteID ||
		tokenType != "DPoP" || !scopeOK || len(scope) != 1 || scope[0] != "license:heartbeat" ||
		!okExp || !(nowMs < expiresAt && expiresAt <= nowMs+300000) ||
		!accessTokenPattern.MatchString(access) || !refreshTokenPattern.MatchString(refresh) {
		return "", "", "", 0, fmt.Errorf("%w: token grant rejected", ErrCredentials)
	}
	return subject, access, refresh, expiresAt, nil
}

// keepForeignGrant is Tokens' pending branch: a refresh (the record already
// holds a refresh token) answered for another subject. The grant is kept,
// the record becomes ready, the old access/refresh stay as they are.
func (c *AgentCredentials) keepForeignGrant(rec *Record, value *Record) (bool, error) {
	if !c.PendingGrant || !rec.Has("refresh") {
		return false, nil
	}
	subject, access, refresh, expiresAt, err := c.grantFields(value)
	if err != nil || subject == c.Binding.OwnerID || !licensing.Identifier(subject) {
		return false, nil
	}
	since := int64(c.Clock())
	if old, ok := PendingGrantOf(rec); ok && old.Subject == subject {
		since = old.Since
	}
	setPendingGrant(rec, PendingGrant{Subject: subject, Access: access, Refresh: refresh, AccessExpiresAt: expiresAt, Since: since})
	rec.Set("phase", "ready")
	rec.Pop("rot")
	return true, c.Write(rec)
}

// pendingAccess returns the kept grant's access token for a node-config
// exchange, refreshing it (as its own subject) when it is about to
// expire. The caller holds the credentials lock. ok false = no usable
// pending grant (an expired-by-age grant is dropped here).
func (t *AgentTransport) pendingAccess(ctx context.Context, rec *Record) (string, bool, error) {
	g, ok := PendingGrantOf(rec)
	if !ok {
		return "", false, nil
	}
	c := t.Credentials
	if int64(c.Clock())-g.Since > PendingGrantMaxAge {
		rec.Pop("pending_grant")
		return "", false, c.Write(rec)
	}
	nowMs := int64(c.Clock() * 1000)
	if g.AccessExpiresAt > nowMs+15000 {
		return g.Access, true, nil
	}
	tokenPayload := NewRecord()
	tokenPayload.Set("grant_type", "refresh_token")
	tokenPayload.Set("refresh_token", g.Refresh)
	tokenPayload.Set("client_id", identity.RenamedInstanceClientID)
	value, err := t.Request(ctx, rec, licensing.TokenPath, tokenPayload, nil)
	if err != nil {
		return "", false, err
	}
	valueRec, isRec := value.(*Record)
	if !isRec {
		return "", false, fmt.Errorf("%w: token response shape required", ErrCredentials)
	}
	subject, access, refresh, expiresAt, err := c.grantFields(valueRec)
	if err != nil {
		return "", false, err
	}
	if subject != g.Subject {
		return "", false, fmt.Errorf("%w: token grant rejected", ErrCredentials)
	}
	setPendingGrant(rec, PendingGrant{Subject: subject, Access: access, Refresh: refresh, AccessExpiresAt: expiresAt, Since: g.Since})
	if err := c.Write(rec); err != nil {
		return "", false, err
	}
	return access, true, nil
}
