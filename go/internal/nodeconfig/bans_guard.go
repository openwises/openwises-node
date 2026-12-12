package nodeconfig

// bans_guard.go — -14b: a banned sharer cannot put plans on sale, edit
// plans or rates, or resume sales (bans.SharerRestricted). Taking plans
// off sale, pausing sales and deleting a plan stay allowed.

import (
	"context"

	"openwises/platform/internal/bans"
)

// ErrRestricted is the neutral refusal of a banned sharer's edit.
var ErrRestricted = &Error{bans.ErrRestricted.Code, bans.ErrRestricted.Zh, bans.ErrRestricted.En}

func init() { extraErrors = append(extraErrors, ErrRestricted) }

// restricted returns ErrRestricted while owner is banned.
func (s *Service) restricted(owner string) error {
	if bans.SharerRestricted(context.Background(), s.DB, owner) != nil {
		return ErrRestricted
	}
	return nil
}
