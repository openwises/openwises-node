package instanceweb

// ide_startup_sync.go (owner 2026-11-14): every IDE start (portal page
// with 打开工作台, the IDE sign-in hop, admin IDE start) makes sure the
// account has the startup extension the current release pins. The root
// extensions job is queued only when the pin differs from the one last
// queued for that account (kv ide_ext_startup:<uid>), so an unchanged
// release costs one KV read. Previously the job ran only at provisioning
// and 「准备 Claude」, so new startup releases never reached existing IDEs.

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// startupPinner is implemented by the IDE host when the extensions job is wired.
type startupPinner interface {
	StartupPin() string
}

var startupQueued sync.Map // "<app ptr>:<uid>" -> struct{} while a queue call runs

func startupKVKey(uid int64) string { return "ide_ext_startup:" + strconv.FormatInt(uid, 10) }

// ensureStartupExtension queues the extensions job when the pinned startup
// VSIX changed for this account. wait=false runs it in the background.
func (a *App) ensureStartupExtension(uid int64, username string, wait bool) {
	host := a.ideDeps().host
	p, ok := host.(startupPinner)
	if !ok || uid <= 0 || !ideUsername.MatchString(username) || !a.Store.DBExists() {
		return
	}
	pin := p.StartupPin()
	if pin == "" {
		return
	}
	key := startupKVKey(uid)
	if cur, found, err := a.Store.KVGet(context.Background(), key); err == nil && found && cur == pin {
		return
	}
	flight := fmt.Sprintf("%p:%d", a, uid)
	if _, busy := startupQueued.LoadOrStore(flight, struct{}{}); busy {
		return
	}
	run := func() {
		defer startupQueued.Delete(flight)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := host.ScheduleExtensionInstall(ctx, uid, username); err != nil {
			a.logf("instanceweb: startup extension for user %d: %v", uid, err)
			// visible without journal access (owner 2026-11-14)
			_ = a.audit(ctx, nil, "system", "ide.startup_sync_failed", username, err.Error())
			return
		}
		_ = a.audit(ctx, nil, "system", "ide.startup_sync", username, "queued "+pin)
		if err := a.Store.KVSet(ctx, key, pin, a.nowUnix()); err != nil {
			a.logf("instanceweb: startup extension record for user %d: %v", uid, err)
		}
	}
	if wait {
		run()
		return
	}
	go run()
}
