package instanceweb

// ide_sso.go — the cloud IDE sign-in hop (/portal/ide-auth, internal/idesso)
// was removed on 2026-12-05 (Desktop is the only maintained client). These
// stubs keep the call sites compiling until the IDE web pieces are retired.

import "context"

// ideSSOLine replaced every IDE password control while the sign-in was on.
const ideSSOLine = "工作台用账号登录，没有单独的 IDE 密码。"

func (a *App) ideSSOOn() bool { return false }

// ideReturn is the IDE hop a sign-in should resume: always none.
func (a *App) ideReturn(_ *OMap) string { return "" }

// ideSSOLogout has no IDE session record left to delete.
func (a *App) ideSSOLogout(_ context.Context, _ *OMap) {}
