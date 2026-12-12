package modproxy

import (
	"context"
	"strings"
	"testing"
)

func setAPIAccess(t *testing.T, r *rig, uid int64, v string) {
	t.Helper()
	if v == "" {
		r.exec("DELETE FROM kv_store WHERE key=?", APIAccessKey(uid))
		return
	}
	if err := (KV{DB: r.db, Cipher: r.c}).Set(context.Background(), APIAccessKey(uid), v, 0); err != nil {
		t.Fatal(err)
	}
}

// Public API calls need the platform admin's grant; workspace and the
// node's own local services do not.
func TestAPIAccessGate(t *testing.T) {
	r := newRig(t, nil)
	setWorkspaceOnly(t, r, WorkspaceOnlyOff)
	for _, v := range []string{"", "0"} {
		setAPIAccess(t, r, 1, v)
		for _, c := range []struct {
			remote string
			hdrs   map[string]string
		}{
			{"198.51.100.7:5000", nil}, // straight from outside
			{"127.0.0.1:5000", map[string]string{"Cf-Connecting-Ip": "198.51.100.7"}}, // through the tunnel / /v1 relay
		} {
			w := sendFrom(r, c.remote, c.hdrs)
			if w.Code != 403 || !strings.Contains(w.Body.String(), "没有开通外部 API 调用") || !strings.Contains(w.Body.String(), "not enabled for API calls") {
				t.Fatalf("grant %q from %s: %d %s", v, c.remote, w.Code, w.Body)
			}
		}
	}
	if r.hits.Load() != 0 {
		t.Fatal("a refused call reached the gateway")
	}
	// local call without the tunnel header (desktop chat via the node, a
	// workspace): not public, no grant needed
	if w := sendFrom(r, "127.0.0.1:5000", nil); w.Code != 200 {
		t.Fatalf("local call refused: %d %s", w.Code, w.Body)
	}
	// granted: public calls pass
	setAPIAccess(t, r, 1, "1")
	if w := sendFrom(r, "198.51.100.7:5000", nil); w.Code != 200 {
		t.Fatalf("granted public call: %d %s", w.Code, w.Body)
	}
}
