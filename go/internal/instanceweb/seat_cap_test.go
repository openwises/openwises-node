package instanceweb

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/upstreamseats"
)

func TestApplySeatCap(t *testing.T) {
	offers := []PublicOffer{{ID: 1, Seats: 1, Enabled: true}, {ID: 2, Seats: 3, Enabled: true}, {ID: 3, Seats: 5, Enabled: true}}
	applySeatCap(offers, 3)
	if !offers[0].Enabled || !offers[1].Enabled || offers[2].Enabled || !offers[2].SoldOut || offers[0].SoldOut {
		t.Fatalf("%+v", offers)
	}
	// A plan the sharer disabled is not "sold out".
	off := []PublicOffer{{ID: 9, Seats: 5, Enabled: false}}
	applySeatCap(off, 0)
	if off[0].SoldOut {
		t.Fatalf("disabled plan marked sold out: %+v", off[0])
	}
	applySeatCap(offers, 0)
	for _, o := range offers {
		if o.Enabled {
			t.Fatalf("sold out offer still enabled: %+v", o)
		}
	}
}

// The seat source decides: no source / unreadable / no subscription
// accounts = no cap; otherwise cap - active users, never below 0.
func TestAvailableSeats(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	if _, known := a.availableSeats(ctx); known {
		t.Fatal("cap applied without a wired gateway")
	}
	out := ""
	var runErr error
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) { return out, runErr }}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaSeatMu.Lock(); delete(gwaSeatSrc, a); gwaSeatMu.Unlock() })
	fresh := func() { gwaSeats(a).at = gwaSeats(a).at.AddDate(-1, 0, 0) }

	out = `[]`
	if _, known := a.availableSeats(ctx); known {
		t.Fatal("cap applied without subscription accounts")
	}
	out = `not json`
	fresh()
	if _, known := a.availableSeats(ctx); known {
		t.Fatal("cap applied on an unreadable account list")
	}
	// one Codex Pro account (5 seats by the default catalog)
	out = `[{"agent":"codex","user":"owner@example.invalid","plan":"pro","lapsed":""}]`
	fresh()
	accts, _ := upstreamseats.Parse(out)
	capacity := upstreamseats.Compute(accts, nil, 0).Cap
	if capacity < 1 {
		t.Fatalf("catalog gives no seats: %d", capacity)
	}
	used := a.seatsUsed(ctx)
	avail, known := a.availableSeats(ctx)
	want := capacity - used
	if want < 0 {
		want = 0
	}
	if !known || avail != want {
		t.Fatalf("avail %d known %v, want %d (cap %d used %d)", avail, known, want, capacity, used)
	}
	// more active users than seats: 0, offers sold out
	for i := int64(0); i <= capacity; i++ {
		if _, err := a.Store.DB.Exec(`INSERT INTO users(username,email,status,expires_at,password_hash,created_at)
VALUES(?, '', 'active', 9999999999, 'MOCK_HASH_000000', 1)`, "seatcap-"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	if avail, known := a.availableSeats(ctx); !known || avail != 0 {
		t.Fatalf("over cap: %d %v", avail, known)
	}
}

func TestMarketAnnouncementNeedsCloudWorkspace(t *testing.T) {
	a, _ := marketApp(t)
	path := filepath.Join(a.PlatformOrdersDir, platformMarketName)
	a.Settings.GatewayPublicURL = "https://gw.node.example.invalid"
	a.Settings.IDEEnabled = false
	if err := a.writeMarketAnnouncement(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("announcement written without the cloud workspace")
	}
	a.Settings.IDEEnabled = true
	if err := a.writeMarketAnnouncement(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("announcement missing with the cloud workspace on", err)
	}
}
