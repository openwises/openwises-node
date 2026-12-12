package agent

// latency.go — the node's latency probes (node 1.0.21,
// docs/node-latency-probe-spec.md): TCP connect time to the probe points of
// the centre's last "latency_probes", 5 samples 1 s apart (3 s timeout
// each), on the first reply that lists them and then every 6 h ±10 min; one
// run at a time, in the background, never through the relay legs.

import (
	"context"
	"math/rand"
	"sync"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

const (
	latencySamples  = 5
	latencyGap      = time.Second
	latencyInterval = 6 * 3600.0
	latencyJitter   = 600.0
)

type latencyState struct {
	mu      sync.Mutex
	probes  []connectivity.LatencyProbe
	results []connectivity.LatencyResult
	next    float64
	running bool
	// seams (tests); nil = system resolver / direct dial / real gap
	resolve connectivity.LatencyResolver
	dial    connectivity.LatencyDialer
	gap     time.Duration
	done    chan struct{} // closed after each run (tests)
}

func (l *latencyState) report() []connectivity.LatencyResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.results) == 0 {
		return nil
	}
	return append([]connectivity.LatencyResult(nil), l.results...)
}

// update takes the reply's probe list and starts a run when one is due.
func (l *latencyState) update(probes []connectivity.LatencyProbe, now float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !sameProbes(l.probes, probes) {
		l.probes = probes
		l.next = 0 // a changed list is measured at once
		// drop results of probe points that are gone
		keep := l.results[:0]
		for _, r := range l.results {
			for _, p := range probes {
				if p.ID == r.Probe {
					keep = append(keep, r)
					break
				}
			}
		}
		l.results = keep
	}
	if l.running || len(l.probes) == 0 || now < l.next {
		return
	}
	l.running = true
	l.next = now + latencyInterval + (rand.Float64()*2-1)*latencyJitter
	probesCopy := append([]connectivity.LatencyProbe(nil), l.probes...)
	resolve, dial, gap, done := l.resolve, l.dial, l.gap, l.done
	if resolve == nil {
		resolve = connectivity.SystemResolve
	}
	if dial == nil {
		dial = connectivity.DirectDial
	}
	if gap == 0 {
		gap = latencyGap
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		res := connectivity.MeasureLatency(ctx, probesCopy, resolve, dial, latencySamples, gap)
		cancel()
		l.mu.Lock()
		l.results = res
		l.running = false
		l.mu.Unlock()
		if done != nil {
			done <- struct{}{}
		}
	}()
}

func sameProbes(a, b []connectivity.LatencyProbe) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
