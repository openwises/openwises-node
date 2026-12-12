package hub

import (
	"strings"
	"testing"
)

type fakeGuard struct {
	live    bool
	renewed int
}

func (g *fakeGuard) ExpiredButLive(string, string) bool { return g.live }
func (g *fakeGuard) Renew(string, string)               { g.renewed++ }

// 2026-12-04 (Hanoi #3): a Deny on a live node whose license only expired
// renews and waits: no registry suspend, no withdraw, no tunnel step
// (the secret is never rotated). A Deny on any other node keeps the
// legacy suspend path.
func TestLiveNodeDenyNeverSuspends(t *testing.T) {
	for _, live := range []bool{true, false} {
		w := newF3World(t)
		w.reg = w.openRegistry(t, false)
		w.seed(t, 10, `["8.8.8.8"]`)
		cap := &f3Capture{}
		s := w.sched(t, cap)
		g := &fakeGuard{live: live}
		s.Guard = g
		res, err, escaped := boundedTick(s, 10)
		if escaped != nil || err != nil || res.Processed != 1 {
			t.Fatalf("live=%v tick = %+v err=%v escaped=%v", live, res, err != nil, escaped != nil)
		}
		joined := strings.Join(cap.lines, "\n")
		if live {
			if g.renewed != 1 || strings.Contains(joined, "suspend") || !strings.Contains(joined, eventLiveDenyDeferred) {
				t.Fatalf("live node: renewed=%d lines=%q", g.renewed, joined)
			}
		} else if g.renewed != 0 || !strings.Contains(joined, "reason=authority_denied") {
			t.Fatalf("other node: renewed=%d lines=%q", g.renewed, joined)
		}
	}
}
