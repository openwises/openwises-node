package nodeconfig

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func ticketExp(t *testing.T, tok string) int64 {
	t.Helper()
	body, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(tok, ".", 2)[0])
	var tk map[string]any
	if json.Unmarshal(body, &tk) != nil {
		t.Fatalf("ticket body %s", body)
	}
	return int64(tk["exp"].(float64))
}

// -15a F: the same leg ticket is repeated until < 30 min are left.
func TestLegTicketReusedUntilThirtyMinutesLeft(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	ttl := int64(RelayTicketTTL / time.Second)
	t0 := int64(1_900_000_000)
	a := legTicket(priv, "inst-r1", "r-de-1", t0)
	if ticketExp(t, a) != t0+ttl {
		t.Fatal("first ticket exp")
	}
	// 59 min later (31 min left): same ticket.
	if b := legTicket(priv, "inst-r1", "r-de-1", t0+59*60); b != a {
		t.Fatal("ticket not reused with 31 min left")
	}
	// Other relay / node: own tickets.
	if legTicket(priv, "inst-r1", "r-fr-1", t0+60) == a || legTicket(priv, "inst-r2", "r-de-1", t0+60) == a {
		t.Fatal("ticket shared across relay/node")
	}
	// 61 min later (29 min left): fresh ticket with a new expiry, then reused.
	c := legTicket(priv, "inst-r1", "r-de-1", t0+61*60)
	if c == a || ticketExp(t, c) != t0+61*60+ttl {
		t.Fatal("ticket not renewed below 30 min")
	}
	if legTicket(priv, "inst-r1", "r-de-1", t0+62*60) != c {
		t.Fatal("renewed ticket not reused")
	}
	// Another signing key never sees the cached ticket.
	_, priv2, _ := ed25519.GenerateKey(nil)
	if legTicket(priv2, "inst-r1", "r-de-1", t0+62*60) == c {
		t.Fatal("ticket reused across keys")
	}
	// A clock that went back (cached exp too far ahead): fresh ticket.
	if d := legTicket(priv, "inst-r1", "r-de-1", t0); ticketExp(t, d) != t0+ttl {
		t.Fatal("clock-back ticket")
	}
}
