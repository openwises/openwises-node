package instanceweb

import (
	"context"
	"strconv"
	"testing"

	"openwises/platform/internal/modproxy"
)

// usage.json carries the seat's fresh seat error and the IDE report, and
// neither once the user switched diagnostics off.
func TestSeatDiagnosticsForUsageReport(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	set := func(k, v string) {
		t.Helper()
		if err := a.Store.KVSet(ctx, k, v, now); err != nil {
			t.Fatal(err)
		}
	}
	if se, d := a.seatDiagnostics(ctx, 7, now); se != nil || d != nil {
		t.Fatalf("none: %s %s", se, d)
	}
	set(modproxy.SeatErrorKey(7), `{"class":"allowance","status":429,"family":"claude","window":"h5","at":`+strconv.FormatInt(now-60, 10)+`}`)
	set(modproxy.IDEDiagKey(7), `{"kind":"diagnose","at":1,"result":"ok","checks":[]}`)
	se, d := a.seatDiagnostics(ctx, 7, now)
	if se == nil || d == nil {
		t.Fatalf("fresh: %s %s", se, d)
	}
	if se, _ := a.seatDiagnostics(ctx, 7, now+seatErrorReportFresh+120); se != nil {
		t.Fatalf("stale error reported: %s", se)
	}
	set(modproxy.SeatErrorKey(7), "")
	if se, _ := a.seatDiagnostics(ctx, 7, now); se != nil {
		t.Fatalf("cleared error reported: %s", se)
	}
	set(modproxy.SeatErrorKey(7), `{"class":"upstream_error","status":502,"at":`+strconv.FormatInt(now, 10)+`}`)
	set(modproxy.IDEDiagOptOutKey(7), "1")
	if se, d := a.seatDiagnostics(ctx, 7, now); se != nil || d != nil {
		t.Fatalf("opted out: %s %s", se, d)
	}
}
