package agent

import (
	"context"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

func TestLatencyRunsOnceAndReportsOnlyAfterAccept(t *testing.T) {
	runs := 0
	s := &OrdersSync{}
	s.latency.resolve = func(ctx context.Context, host string) (string, string, error) { return "tcp4", "192.0.2.1", nil }
	s.latency.dial = func(ctx context.Context, network, addr, sni string) (time.Duration, error) {
		runs++
		return 40 * time.Millisecond, nil
	}
	s.latency.gap = time.Millisecond
	s.latency.done = make(chan struct{}, 4)
	probes := []connectivity.LatencyProbe{{ID: "c-de-1", Host: "openwises.com", Port: 443}}
	if x := s.extra(); x.Latency != nil {
		t.Fatal("latency sent before a run")
	}
	s.latency.update(probes, 1000)
	<-s.latency.done
	if runs != latencySamples {
		t.Fatalf("samples %d", runs)
	}
	if x := s.extra(); x.Latency != nil {
		t.Fatal("latency sent before the centre accepted the cap")
	}
	s.accepts = map[string]bool{connectivity.CapLatencyProbe: true}
	if x := s.extra(); len(x.Latency) != 1 || x.Latency[0].MedianMS != 40 || x.Latency[0].Samples != 5 {
		t.Fatalf("report %+v", x.Latency)
	}
	// same list, not due: no second run
	s.latency.update(probes, 2000)
	select {
	case <-s.latency.done:
		t.Fatal("ran again before 6 h")
	case <-time.After(50 * time.Millisecond):
	}
	// a changed list is measured at once; results of removed points go
	s.latency.update([]connectivity.LatencyProbe{{ID: "r-de-1", Host: "relay-de.openwises.com", Port: 8443}}, 3000)
	<-s.latency.done
	if x := s.extra(); len(x.Latency) != 1 || x.Latency[0].Probe != "r-de-1" {
		t.Fatalf("after change %+v", x.Latency)
	}
	// due again after the interval
	s.latency.update([]connectivity.LatencyProbe{{ID: "r-de-1", Host: "relay-de.openwises.com", Port: 8443}}, 3000+latencyInterval+latencyJitter+1)
	<-s.latency.done
}
