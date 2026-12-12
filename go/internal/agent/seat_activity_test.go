package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
)

// 1.0.24: the usage rows' last_active / conv_24h go along only after the
// centre accepted seat_activity; rows without both or out of range stay out.
func TestSeatActivityAfterAccept(t *testing.T) {
	s, base, _, _ := capsSetup(t, false)
	f := &fakeExtraSender{fakeCapsSender: *base}
	s.Sender = f
	usage := `{"schema_version":1,"seats":[` +
		`{"seat_ref":"sco_0123456789abcdef0123456789abcdef","usage":{"claude":{"h5":10,"week":5}},"last_active":1795000000,"conv_24h":4},` +
		`{"seat_ref":"sco_1123456789abcdef0123456789abcdef","usage":{"claude":{"h5":1,"week":1}},"last_active":0,"conv_24h":0},` +
		`{"seat_ref":"sco_2123456789abcdef0123456789abcdef","usage":{"claude":{"h5":1,"week":1}},"last_active":5,"conv_24h":20000},` +
		`{"seat_ref":"sco_3123456789abcdef0123456789abcdef","usage":{"claude":{"h5":1,"week":1}}}]}`
	if err := os.WriteFile(filepath.Join(s.Dir, "usage.json"), []byte(usage), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.extra) != 1 || f.extra[0].SeatActivity != nil {
		t.Fatalf("sent before the centre accepted: %+v", f.extra)
	}
	if len(f.usage) == 0 || len(f.usage[len(f.usage)-1]) != 4 {
		t.Fatalf("usage rows lost: %+v", f.usage)
	}
	f.accepts = []string{connectivity.CapSeatActivity}
	for i := 0; i < 2; i++ {
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	got := f.extra[len(f.extra)-1].SeatActivity
	want := map[string]connectivity.SeatActivity{
		"sco_0123456789abcdef0123456789abcdef": {LastActive: 1795000000, Conv24h: 4},
		"sco_1123456789abcdef0123456789abcdef": {},
	}
	if len(got) != len(want) {
		t.Fatalf("activity %+v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("activity %+v", got)
		}
	}
}
