package instanceweb

import (
	"context"
	"fmt"
	"strings"
)

// Server-terminal administrator recovery for the Go instance binary
// (cmd/instance -admins / -admin-reset / -turnstile-disable), the Go
// counterparts of the retired `python -m app.admin admins`,
// `admins-reset` and `turnstile-disable`. They act on the existing
// database in place, as the service account, and never enable a disabled
// administrator.

// AdminCLIList returns one "id<TAB>username<TAB>status<TAB>must_change=N"
// line per administrator (python -m app.admin admins).
func AdminCLIList(ctx context.Context, a *App) ([]string, error) {
	if err := a.admEnsureAdmins(ctx); err != nil {
		return nil, err
	}
	rows, err := a.admListAdmins(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%v\t%s\t%s\tmust_change=%v", r["id"], pyStr(r["username"]), pyStr(r["status"]), r["must_change"]))
	}
	return out, nil
}

// AdminCLIReset sets a new password for the named administrator and
// forces a change at the next sign-in. An empty password generates a
// temporary one (as admins-reset did), returned so the caller can show it
// once. Other sessions of that administrator end and open recovery links
// are spent (admSetAdminPassword). The password policy is the web one.
func AdminCLIReset(ctx context.Context, a *App, username, password string) (generated string, err error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", fmt.Errorf("administrator name required")
	}
	if err := a.admEnsureAdmins(ctx); err != nil {
		return "", err
	}
	row, err := a.admGetByUsername(ctx, username)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", fmt.Errorf("no administrator named %q (list them with -admins)", username)
	}
	if password == "" {
		password = a.admGenPassword()
		generated = password
	} else if admPasswordPolicyError(password) != "" {
		return "", fmt.Errorf("password rejected: at least %d characters with both letters and digits", admMinPasswordLen)
	}
	if err := a.admSetAdminPassword(ctx, row["id"], password, true); err != nil {
		return "", err
	}
	if err := a.audit(ctx, nil, "cli", "admin.password_reset_local", username, ""); err != nil {
		return "", err
	}
	return generated, nil
}

// AdminCLITurnstileDisable turns Turnstile off (python -m app.admin
// turnstile-disable) when a bad key blocks every sign-in.
func AdminCLITurnstileDisable(ctx context.Context, a *App) error {
	return a.Store.KVSet(ctx, "turnstile_enabled", "0", a.nowUnix())
}
