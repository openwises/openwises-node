package nodeconfig

import (
	"net/url"
	"openwises/platform/internal/apiaccess"
	"strconv"
	"strings"
	"testing"
)

func TestBuyerSSOSeatHostAndSignature(t *testing.T) {
	s := testService(t)
	state := strings.Repeat("b2", 16)
	seat1 := "sco_" + strings.Repeat("1", 32)
	seat2 := "sco_" + strings.Repeat("2", 32)
	other := "sco_" + strings.Repeat("3", 32)
	// no seat table yet: no seat, not an error
	if _, err := s.BuyerSSO("buyer", "inst-a", "nabc.openwises.com", state, ""); err != ErrNoSeat {
		t.Fatalf("no table: %v", err)
	}
	for _, q := range []string{
		`CREATE TABLE seat_market(seat_ref TEXT PRIMARY KEY,customer_id TEXT NOT NULL,instance_id TEXT NOT NULL,buyer_ref TEXT NOT NULL,reveal_secret TEXT NOT NULL,created INTEGER NOT NULL)`,
		`INSERT INTO seat_market VALUES('` + seat1 + `','buyer','inst-a','b','r',10)`,
		`INSERT INTO seat_market VALUES('` + other + `','someone','inst-a','b','r',10)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuyerSSO("buyer", "inst-a", "nabc.openwises.com", state, ""); err != ErrNoHost {
		t.Fatalf("node has not taken the key: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		who, host, state, seat string
		want                   error
	}{
		{"nobody", "nabc.openwises.com", state, "", ErrNoSeat},
		{"buyer", "nabc.openwises.com", state, other, ErrNoSeat}, // someone else's seat
		{"buyer", "evil.example.com", state, "", ErrState},
		{"buyer", "nabc.openwises.com", "short", "", ErrState},
		{"buyer", "nabc.openwises.com", state, "bad seat", ErrState},
	} {
		if _, err := s.BuyerSSO(c.who, "inst-a", c.host, c.state, c.seat); err != c.want {
			t.Errorf("%+v: %v", c, err)
		}
	}
	target, err := s.BuyerSSO("buyer", "inst-a", "NABC.openwises.com", state, "")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	q := u.Query()
	if u.Scheme != "https" || u.Host != "nabc.openwises.com" || u.Path != NodeBuyerSSOPath || q.Get("iid") != "inst-a" ||
		q.Get("state") != state || q.Get("seat") != seat1 {
		t.Fatalf("target %s", target)
	}
	exp, _ := strconv.ParseInt(q.Get("exp"), 10, 64)
	var secret string
	_ = s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret)
	if exp != testNow+AssertionTTL || q.Get("sig") != BuyerSSOSig(secret, "inst-a", "nabc.openwises.com", state, seat1, exp, q.Get("n")) {
		t.Fatal("signature")
	}
	if q.Get("sig") == SSOSig(secret, "inst-a", "nabc.openwises.com", state, exp, q.Get("n")) {
		t.Fatal("buyer assertion must differ from an admin one")
	}
	// two seats: the buyer chooses
	if _, err := s.DB.Exec(`INSERT INTO seat_market VALUES('` + seat2 + `','buyer','inst-a','b','r',20)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuyerSSO("buyer", "inst-a", "nabc.openwises.com", state, ""); err != ErrChooseSeat {
		t.Fatalf("two seats: %v", err)
	}
	if seats, _ := s.BuyerSeats("buyer", "inst-a"); len(seats) != 2 || seats[0].Ref != seat2 {
		t.Fatalf("seats %+v", seats)
	}
	if target, err := s.BuyerSSO("buyer", "inst-a", "nabc.openwises.com", state, seat2); err != nil || !strings.Contains(target, "seat="+seat2) {
		t.Fatal(target, err)
	}
}

// One account (owner 2026-11-12): a customer without a seat gets the
// account assertion; the email travels only as a hash, and only when
// verified.
func TestBuyerAccountSSO(t *testing.T) {
	s := testService(t)
	state := strings.Repeat("c3", 16)
	acct := strings.Repeat("d", 32)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuyerAccountSSO(acct, "a@example.com", true, "inst-a", "nabc.openwises.com", state); err != ErrNoHost {
		t.Fatalf("node has not taken the key: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ who, host, state string }{{"", "nabc.openwises.com", state}, {acct, "evil.example.com", state}, {acct, "nabc.openwises.com", "short"}} {
		if _, err := s.BuyerAccountSSO(c.who, "a@example.com", true, "inst-a", c.host, c.state); err != ErrState {
			t.Errorf("%+v: %v", c, err)
		}
	}
	var secret string
	if err := s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	for _, verified := range []bool{true, false} {
		target, err := s.BuyerAccountSSO(acct, " A@Example.com ", verified, "inst-a", "NABC.openwises.com", state)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(target)
		q := u.Query()
		want := ""
		if verified {
			want = AccountEmailHash(secret, "a@example.com")
		}
		if u.Host != "nabc.openwises.com" || u.Path != NodeBuyerSSOPath || q.Get("acct") != acct || q.Get("em") != want || q.Has("seat") || strings.Contains(target, "example.com%") {
			t.Fatalf("target %s", target)
		}
		exp, _ := strconv.ParseInt(q.Get("exp"), 10, 64)
		if q.Get("sig") != BuyerAccountSig(secret, "inst-a", "nabc.openwises.com", state, acct, want, exp, q.Get("n")) {
			t.Fatal("signature")
		}
	}
}

func TestLookupVerifiedEmail(t *testing.T) {
	s := testService(t)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	now := s.now()
	if _, err := s.LookupVerifiedEmail("inst-a", "a@example.com", now, "x"); err != ErrLookupAuth {
		t.Fatalf("node has not taken the key: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT,password TEXT,role TEXT,verified INTEGER,disabled INTEGER,created INTEGER)`,
		`INSERT INTO accounts(id,email,password,role,verified,disabled,created) VALUES('` + strings.Repeat("a", 32) + `','a@example.com','x','buyer',1,0,1)`,
		`INSERT INTO accounts(id,email,password,role,verified,disabled,created) VALUES('` + strings.Repeat("b", 32) + `','unverified@example.com','x','buyer',0,0,1)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	id, err := s.LookupVerifiedEmail("inst-a", " A@Example.com", now, EmailLookupSig(secret, "inst-a", "a@example.com", now))
	if err != nil || id != strings.Repeat("a", 32) {
		t.Fatalf("lookup: %q %v", id, err)
	}
	if _, err := s.LookupVerifiedEmail("inst-a", "unverified@example.com", now, EmailLookupSig(secret, "inst-a", "unverified@example.com", now)); err != ErrNoAccount {
		t.Fatalf("unverified: %v", err)
	}
	for name, c := range map[string]struct {
		ts  int64
		sig string
	}{"stale": {now - 1000, EmailLookupSig(secret, "inst-a", "a@example.com", now-1000)}, "bad sig": {now, strings.Repeat("0", 64)}} {
		if _, err := s.LookupVerifiedEmail("inst-a", "a@example.com", c.ts, c.sig); err != ErrLookupAuth {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The API grant rides on the sign-in assertion only for accounts the
// platform admin enabled; a missing grant means no access.
func TestBuyerSSOCarriesAPIGrant(t *testing.T) {
	s := testService(t)
	for _, stmt := range apiaccess.Schema {
		if _, err := s.DB.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	state := strings.Repeat("c3", 16)
	acct := strings.Repeat("d", 32)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	get := func() url.Values {
		target, err := s.BuyerAccountSSO(acct, "a@example.com", true, "inst-a", "nabc.openwises.com", state)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(target)
		return u.Query()
	}
	if q := get(); q.Has("api") || q.Has("asig") {
		t.Fatal("grant sent for an account without access")
	}
	if _, err := s.DB.Exec(`INSERT INTO account_api_access(uid,allowed,updated,actor) VALUES(?,1,1,'admin')`, acct); err != nil {
		t.Fatal(err)
	}
	// Kris 11-22: grants are off for everyone (APIGrantsEnabled) until the
	// address-leak fix, even for an allowed account.
	if q := get(); APIGrantsEnabled != (q.Get("api") == "1") || (APIGrantsEnabled && q.Get("asig") != APIGrantSig(secret, "inst-a", "nabc.openwises.com", state, q.Get("n"))) {
		t.Fatalf("grant state wrong: %v", q)
	}
	if _, err := s.DB.Exec(`UPDATE account_api_access SET allowed=0 WHERE uid=?`, acct); err != nil {
		t.Fatal(err)
	}
	if q := get(); q.Has("api") {
		t.Fatal("grant still sent after it was turned off")
	}
}

func TestBuyerSSOCarriesLang(t *testing.T) {
	s := testService(t)
	state := strings.Repeat("c3", 16)
	acct := strings.Repeat("d", 32)
	if _, err := s.Load("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE node_config SET applied_rev=rev WHERE instance_id='inst-a'`); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"zh", "en", "", "fr"} {
		target, err := s.BuyerAccountSSOLang(acct, "a@example.com", true, "inst-a", "nabc.openwises.com", state, lang)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(target)
		q := u.Query()
		if lang == "zh" || lang == "en" {
			if q.Get("lang") != lang || q.Get("lsig") != LangSig(secret, "inst-a", "nabc.openwises.com", state, q.Get("n"), lang) {
				t.Fatalf("%s: %v", lang, q)
			}
		} else if q.Has("lang") || q.Has("lsig") {
			t.Fatalf("%q sent: %v", lang, q)
		}
	}
}
