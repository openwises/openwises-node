package instanceweb

// ide_hosts.go — public names for this node's cloud IDEs (owner
// 2026-11-11: every IDE has a stable https address, no extra steps).
//
// With PLATFORM_IDE_URL_TEMPLATE=https://{host_label}.<zone> each IDE
// user's address is https://ide-<24 hex>.<zone> (ideHostLabel: HMAC of
// this node's session secret, so the centre never learns the user id).
// RunPlatformOrders writes, each pass, the hand-off file
//
//	ide-hosts.json  {"schema_version":1,"generated_at":<unix>,
//	                 "hosts":["ide-<24 hex>",…]}
//
// listing the label of every IDE the node relay routes (the same rule as
// the moderation proxy's IDE routes: active, unexpired, SSH allowed, a
// gateway key). The agent forwards it in the node-config exchange; the
// centre points each <label>.<zone> at this node's tunnel, whose ingress
// sends it to the relay (MODPROXY_IDE_RANDOM_HOSTS=1), which forwards to
// the user's own code-server. Without {host_label} in the template the
// list is empty (the centre removes any names). Nothing secret is
// written.

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
)

const (
	ideHostsName = "ide-hosts.json"
	// ideHostsMax is the centre's limit per node.
	ideHostsMax = 32
)

const ideHostsSQL = "SELECT i.user_id FROM ide_access i " +
	"JOIN users u ON u.id=i.user_id LEFT JOIN plans p ON p.id=u.plan_id " +
	"WHERE u.status='active' AND u.expires_at>? " +
	"AND (u.ssh_access=1 OR p.ssh_access=1) " +
	"AND EXISTS(SELECT 1 FROM gateway_keys k WHERE k.user_id=u.id AND k.key_id IS NOT NULL) " +
	"ORDER BY i.user_id LIMIT ?"

// IDEHostLabels returns the route labels of the routable IDEs (sorted).
func (a *App) IDEHostLabels(ctx context.Context) ([]string, error) {
	labels := []string{}
	if !strings.Contains(a.Settings.IDEURLTemplate, "{host_label}") {
		return labels, nil
	}
	if ok, err := usrTableExists(ctx, a.Store.DB, "ide_access"); err != nil || !ok {
		return labels, err
	}
	rows, err := a.Store.Rows(ctx, ideHostsSQL, a.nowUnix(), ideHostsMax+1)
	if err != nil {
		return nil, err
	}
	if len(rows) > ideHostsMax {
		a.logf("instance: ide hosts: more than %d IDE users; only the first %d get a public name", ideHostsMax, ideHostsMax)
		rows = rows[:ideHostsMax]
	}
	for _, r := range rows {
		label, err := a.ideHostLabel(r["user_id"])
		if err != nil {
			return nil, err
		}
		labels = append(labels, label)
	}
	sort.Strings(labels)
	return labels, nil
}

// WriteIDEHosts writes ide-hosts.json (no hand-off directory: nothing to
// do). It is rewritten every pass (generated_at) so the agent can tell it
// is current.
func (a *App) WriteIDEHosts(ctx context.Context) error {
	if a.PlatformOrdersDir == "" {
		return nil
	}
	labels, err := a.IDEHostLabels(ctx)
	if err != nil {
		return err
	}
	hosts := make([]any, 0, len(labels))
	for _, l := range labels {
		hosts = append(hosts, l)
	}
	return writePrivateJSON(filepath.Join(a.PlatformOrdersDir, ideHostsName), map[string]any{
		"schema_version": 1, "generated_at": a.nowUnix(), "hosts": hosts})
}
