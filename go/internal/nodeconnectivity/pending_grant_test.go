package connectivity

import (
	"strings"
	"testing"
)

// Owner rebind window (1.0.19): a refresh answered for another subject.
func TestPendingGrantKeptOnlyWhenEnabled(t *testing.T) {
	foreign := strings.Replace(validTokensJSON(), "00000000000000000000000000000001", "00000000000000000000000000000002", 1)
	run := func(enabled, withRefresh bool) (*AgentCredentials, error) {
		creds := newTestCreds(t)
		creds.PendingGrant = enabled
		if withRefresh {
			setRecord(t, creds, func(r *Record) {
				r.Set("phase", "rotating")
				r.Set("refresh", "wi_rt_"+strings.Repeat("c", 32))
			})
		}
		return creds, creds.Locked(func() error {
			rec, err := creds.Read()
			if err != nil {
				return err
			}
			return creds.Tokens(rec, mustParseRecord(t, foreign))
		})
	}
	if _, err := run(false, true); err == nil {
		t.Fatal("foreign subject accepted without PendingGrant")
	}
	if _, err := run(true, false); err == nil {
		t.Fatal("foreign subject kept on a first grant (no refresh yet)")
	}
	creds, err := run(true, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := readRecord(t, creds)
	g, ok := PendingGrantOf(rec)
	if !ok || g.Subject != "00000000000000000000000000000002" || g.Access != "wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("pending grant %+v %v", g, ok)
	}
	if p, _ := rec.Str("phase"); p != "ready" {
		t.Fatalf("phase %s", p)
	}
	if a, _ := rec.Str("access"); a == g.Access {
		t.Fatal("foreign access installed as the node's own")
	}
	if v, err := creds.View(); err != nil || !v.PendingGrant {
		t.Fatalf("view %+v %v", v, err)
	}
	// still a foreign subject with a bad shape: rejected as before
	bad := strings.Replace(foreign, `"DPoP"`, `"Bearer"`, 1)
	err = creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		return creds.Tokens(rec, mustParseRecord(t, bad))
	})
	if err == nil {
		t.Fatal("bad grant accepted")
	}
}

func TestRebindAckAndReplyShapes(t *testing.T) {
	ok := []RebindAck{{rbTestID, "accepted", ""}, {rbTestID, "applied", ""}, {rbTestID, "failed", "signature"}}
	for _, a := range ok {
		if !ValidRebindAck(&a) {
			t.Fatalf("valid ack refused %+v", a)
		}
	}
	bad := []RebindAck{{"rb_x", "accepted", ""}, {rbTestID, "accepted", "x"}, {rbTestID, "done", ""}, {rbTestID, "failed", "Bad-Code"}}
	for _, a := range bad {
		if ValidRebindAck(&a) {
			t.Fatalf("bad ack sent %+v", a)
		}
	}
	body := mustParseRecord(t, `{"rev":3,"config":null,"owner_rebind":"a.b.c","owner_rebind_ack":{"rebind_id":"`+rbTestID+`","state":"acked"}}`)
	var out NodeConfigReply
	if !takeRebind(body, &out) || out.RebindToken != "a.b.c" || out.RebindAckState != "acked" || body.Has("owner_rebind") || body.Has("owner_rebind_ack") {
		t.Fatalf("take %+v", out)
	}
	for _, s := range []string{`{"owner_rebind":1}`, `{"owner_rebind":""}`, `{"owner_rebind_ack":{"rebind_id":"rb_1","state":"acked"}}`,
		`{"owner_rebind_ack":{"rebind_id":"` + rbTestID + `","state":"acked","x":1}}`} {
		if takeRebind(mustParseRecord(t, s), &NodeConfigReply{}) {
			t.Fatalf("malformed reply taken: %s", s)
		}
	}
}

const rbTestID = "rb_0123456789abcdef01234567"
