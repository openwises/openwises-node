package claudesettings

// First-run onboarding pre-seed (owner 2026-11-21): a buyer's first
// `claude` in a workspace showed Claude Code's first-run screens (the
// 「Choose the text style」 theme picker, then "Make auto mode your default
// permission mode?") and users read them as an error. Checked against the
// pinned Claude Code 2.1.323 with the managed profile (gateway key already
// approved in customApiKeyResponses, ~/workspace trusted,
// permissions.defaultMode "default"):
//
//   - hasCompletedOnboarding: true skips the whole first-run flow (theme
//     picker included);
//   - theme: "dark" is the picker's preselected choice, written only when
//     the user has none, so /theme keeps working;
//   - hasSeenAutoDefaultNudge: true stops the auto-mode offer, which the
//     node's default mode would otherwise trigger at every first start
//     (auto mode cannot run through the OpenWises gateway).
//
// A user's own values are kept: only missing keys are added, and
// hasCompletedOnboarding only ever changes to true.

// OnboardingKeys are the ~/.claude.json keys SeedOnboarding may add.
var OnboardingKeys = []string{"hasCompletedOnboarding", "theme", "hasSeenAutoDefaultNudge"}

// SeedOnboarding marks Claude Code's first run as done in ~/.claude.json,
// keeping everything else.
func SeedOnboarding(existing []byte) ([]byte, error) {
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	top := objectMembers(existing)
	changed := false
	if i := find(top, "hasCompletedOnboarding"); i < 0 || string(compact(top[i].val)) != "true" {
		top, changed = set(top, "hasCompletedOnboarding", []byte("true")), true
	}
	if find(top, "theme") < 0 {
		top, changed = set(top, "theme", []byte(`"dark"`)), true
	}
	if find(top, "hasSeenAutoDefaultNudge") < 0 {
		top, changed = set(top, "hasSeenAutoDefaultNudge", []byte("true")), true
	}
	if !changed {
		return existing, nil
	}
	return encodeObject(top), nil
}
