package nodeinstall

// bans_guard.go — -14b: a banned sharer gets no install code and no new
// or re-registered node (bans.SharerRestricted); Screen (set by the
// portal) matches the installer's machine against the ban blocklist.

import (
	"context"

	"openwises/platform/internal/bans"
)

var (
	// ErrRestricted is the neutral refusal for a banned owner.
	ErrRestricted = &Error{bans.ErrRestricted.Code}
	// ErrReview: the install is held for an administrator's review.
	ErrReview = &Error{bans.ErrReview.Code}
)

func (s *Service) banGuard(owner, machine string) error {
	if bans.SharerRestricted(context.Background(), s.DB, owner) != nil {
		return ErrRestricted
	}
	if s.Screen == nil {
		return nil
	}
	switch err := s.Screen(owner, machine); err {
	case nil:
		return nil
	case bans.ErrReview:
		return ErrReview
	default:
		return ErrRestricted
	}
}
