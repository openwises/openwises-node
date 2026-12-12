package instanceweb

import "context"

// IdeProvisionJob is the root ide-provision-job behind ide.provision_ide:
// it returns the IDE port and whether the IDE already existed. The
// temporary password stays in ide_access (temp=1); the user sets their own.
type IdeProvisionJob func(ctx context.Context, uid int64, username, actor string) (port int64, existing bool, err error)

// UsrSetIDEProvision routes ProvisionIDE (admin ide_provision and the
// activation path) through f. Call before WireOpsWorker; nil leaves the
// current host unchanged.
func UsrSetIDEProvision(a *App, f IdeProvisionJob) {
	if f == nil {
		return
	}
	UsrSetHostOps(a, provisionJobHost{usrHostOps: a.usrHost(), a: a, f: f})
}

type provisionJobHost struct {
	usrHostOps
	a *App
	f IdeProvisionJob
}

func (h provisionJobHost) ProvisionIDE(ctx context.Context, uid int64, username, actor string) (map[string]any, error) {
	if actor == "" {
		actor = "system" // Python provision_ide default
	}
	port, existing, err := h.f(ctx, uid, username, actor)
	if err != nil {
		return nil, err
	}
	u, err := h.a.ideURL(username, port, uid)
	if err != nil {
		return nil, err
	}
	return map[string]any{"url": u, "temp_password": nil, "existing": existing}, nil
}
