package instanceweb

import (
	"net/http"

	"openwises/platform/internal/seatcaps"
)

// GET /portal/seat-caps (node 1.0.40, docs/seat-capabilities.md): the
// signed-in user's effective seat permissions, read-only, titles in their
// language. Phase 1 has no plan or seat overrides (the owner UI comes
// later), so this is the seat role's defaults; every capability the role
// can never be granted is flagged.
func (a *App) handleSeatCaps(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	user, _, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if user == nil {
		resp := jsonResponse(401, map[string]any{"error": "sign_in"})
		resp.header.Set("Cache-Control", "no-store")
		return resp, nil
	}
	body, err := seatCapsBody(a.lang(r))
	if err != nil {
		return nil, err
	}
	resp := jsonResponse(200, body)
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

func seatCapsBody(lang string) (map[string]any, error) {
	reg, err := seatcaps.Load()
	if err != nil {
		return nil, err
	}
	never := map[string]bool{}
	for _, id := range reg.Never(seatcaps.RoleSeat) {
		never[id] = true
	}
	caps := []any{}
	for _, v := range reg.Views(seatcaps.RoleSeat, lang) {
		caps = append(caps, map[string]any{"id": v.ID, "title": v.Title, "allowed": v.Allowed,
			"grantable": !never[v.ID], "status": v.Status})
	}
	return map[string]any{"schema_version": 1, "role": seatcaps.RoleSeat, "capabilities": caps}, nil
}
