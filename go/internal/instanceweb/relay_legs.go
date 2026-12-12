package instanceweb

// relay_legs.go (speed plan 2b): keep idle "legs" from this node to the route
// relays the centre assigned to it, so a Desktop can reach the workspace sshd
// through a relay with the SAME one-time channel link as /market/channel.
// The link is checked here exactly as there (channelOpen); the relay only
// splices bytes. Off unless the relays file lists relays for this node: with
// no file or an empty list, nothing is dialled (today's behaviour).

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/relay"
)

// RelaysDoc is the relays file (written from the centre's node document).
type RelaysDoc struct {
	Node   string       `json:"node"`
	Relays []RelayEntry `json:"relays"`
}

type RelayEntry struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Ticket string `json:"ticket"`
}

// LegsPerRelay idle legs are kept per relay.
const LegsPerRelay = 2

func readRelays(path string) (RelaysDoc, bool) {
	var d RelaysDoc
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 64<<10 || json.Unmarshal(b, &d) != nil || !relay.ValidNode(d.Node) {
		return RelaysDoc{}, false
	}
	var ok []RelayEntry
	for _, r := range d.Relays {
		if r.ID != "" && len(r.ID) <= 64 && strings.HasPrefix(r.URL, "wss://") && r.Ticket != "" {
			ok = append(ok, r)
		}
	}
	d.Relays = ok
	return d, true
}

// RunRelayLegs keeps LegsPerRelay legs per listed relay until ctx ends,
// re-reading the file every minute (relays added, removed or re-ticketed).
func RunRelayLegs(ctx context.Context, a *App, path string) {
	if path == "" {
		return
	}
	type running struct {
		url    string
		cancel context.CancelFunc
	}
	var mu sync.Mutex
	active := map[string]running{} // relay id -> legs running for this URL
	tickets := map[string]string{} // relay id -> latest ticket (read at each dial)
	ticketOf := func(id string) func() string {
		return func() string { mu.Lock(); defer mu.Unlock(); return tickets[id] }
	}
	sync1 := func() {
		d, _ := readRelays(path)
		want := map[string]RelayEntry{}
		for _, r := range d.Relays {
			want[r.ID] = r
		}
		mu.Lock()
		defer mu.Unlock()
		for id, run := range active {
			// Only a removed relay or a new URL stops legs; a refreshed ticket
			// does not (it is used at the next dial). Live sessions are never cut.
			if r, ok := want[id]; !ok || run.url != r.URL {
				run.cancel()
				delete(active, id)
				delete(tickets, id)
			}
		}
		for id, r := range want {
			tickets[id] = r.Ticket
			if _, ok := active[id]; ok {
				continue
			}
			c, cancel := context.WithCancel(ctx)
			active[id] = running{url: r.URL, cancel: cancel}
			for i := 0; i < LegsPerRelay; i++ {
				go relay.KeepLeg(c, r.URL, d.Node, ticketOf(id), a.relayOpener(r.ID))
			}
		}
	}
	sync1()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sync1()
		}
	}
}

// relayOpener checks a link handed down a leg exactly as /market/channel does.
func (a *App) relayOpener(relayID string) relay.Opener {
	return func(get func(string) string) (net.Conn, int) {
		backend, code, reason, link, err := a.channelOpen(context.Background(), get)
		if err != nil {
			return nil, 500
		}
		if backend == nil {
			seat := get("seat")
			if len(seat) > 16 {
				seat = seat[:16]
			}
			a.logf("instance: relay %s channel refused seat=%q reason=%s status=%d", relayID, seat, reason, code)
			return nil, code
		}
		_ = a.audit(context.Background(), nil, "market:"+link.seat, "market.channel_opened", link.seat, "workspace SSH channel opened through route relay "+relayID)
		return backend, 0
	}
}
