package freebenefit

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

const now = int64(2_000_000_000)

var ctx = context.Background()

func fixture(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range append([]string{`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT)`}, Schema...) {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func fp(c byte) string { return strings.Repeat(string(c), 64) }

func account(t *testing.T, db *sql.DB, uid, email, device string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO accounts VALUES(?,?)`, uid, email); err != nil {
		t.Fatal(err)
	}
	if err := RecordSignup(ctx, db, uid, Signals{Device: device, IP: "203.0.113.7", Country: "vn", UA: "UA", Lang: "zh-CN"}, now); err != nil {
		t.Fatal(err)
	}
}

func acquire(t *testing.T, db *sql.DB, uid, email string, extra ...string) Decision {
	t.Helper()
	d, err := AcquireDB(db, BenefitFreeNode, uid, email, extra, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestNormalizeEmail(t *testing.T) {
	for in, want := range map[string]string{
		"J.Doe+x@GMail.com":      "jdoe@gmail.com",
		"j.d.o.e@googlemail.com": "jdoe@gmail.com",
		"a.b+news@example.com":   "a.b@example.com",
		" A@Example.COM. ":       "a@example.com",
		"no-at-sign":             "",
		"+only@example.com":      "+only@example.com",
		"@example.com":           "",
	} {
		if got := NormalizeEmail(in); got != want {
			t.Errorf("NormalizeEmail(%q) = %q, want %q", in, got, want)
		}
	}
	if EmailKey("J.Doe@gmail.com") != EmailKey("jdoe+1@googlemail.com") {
		t.Fatal("gmail spellings must share a key")
	}
}

func TestKeysAreHashedAndValidated(t *testing.T) {
	if BrowserKey("xyz") != "" || BrowserKey("") != "" || MachineKey(strings.ToUpper(fp('a'))) != "" {
		t.Fatal("malformed fingerprints must give no key")
	}
	k := BrowserKey(fp('a'))
	if !strings.HasPrefix(k, "b:") || strings.Contains(k, fp('a')) || len(k) != 42 {
		t.Fatalf("browser key %q not a prefixed hash", k)
	}
	if MachineKey(fp('a')) == "m:"+k[2:] {
		t.Fatal("machine and browser keys must be domain separated")
	}
}

func TestDisposable(t *testing.T) {
	if !IsDisposable("x@mailinator.com") || !IsDisposable("x@sub.mailinator.com") {
		t.Fatal("mailinator must be disposable")
	}
	for _, a := range []string{"x@gmail.com", "x@qq.com", "x@163.com", "x@example.org", "nope"} {
		if IsDisposable(a) {
			t.Fatalf("%s must not be disposable", a)
		}
	}
}

func TestSignupRecordStoresHashesOnly(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	var key, ip, country, ua, lang string
	if err := db.QueryRow(`SELECT device_key,ip_hash,country,ua_hash,lang FROM signup_devices WHERE uid='u1'`).Scan(&key, &ip, &country, &ua, &lang); err != nil {
		t.Fatal(err)
	}
	if key != BrowserKey(fp('a')) || strings.Contains(ip, "203.0.113.7") || ip == "" || country != "VN" || ua == "UA" || lang != "zh-CN" {
		t.Fatalf("unexpected record %q %q %q %q %q", key, ip, country, ua, lang)
	}
}

// Rule 1 (dash.wises.me): one free benefit per browser device, first
// user wins; any number of accounts may still exist.
func TestOneFreeNodePerBrowserDevice(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", fp('a'))
	account(t, db, "u3", "c@example.com", fp('c'))
	if d := acquire(t, db, "u1", "a@example.com"); !d.Allowed {
		t.Fatalf("first account refused: %+v", d)
	}
	if d := acquire(t, db, "u1", "a@example.com"); !d.Allowed {
		t.Fatalf("holder refused on repeat: %+v", d)
	}
	d := acquire(t, db, "u2", "b@example.com")
	if d.Allowed || d.Reason != ReasonDevice || d.OtherUID != "u1" {
		t.Fatalf("second account on the device: %+v", d)
	}
	if d := acquire(t, db, "u3", "c@example.com"); !d.Allowed {
		t.Fatalf("other device refused: %+v", d)
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM free_benefit_reviews WHERE uid='u2'`).Scan(&state); err != nil || state != StatePending {
		t.Fatalf("refusal not queued for review: %q %v", state, err)
	}
}

// A browser seen later (install page) counts like the signup browser.
func TestLaterBrowserKeyCounts(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", "")
	acquire(t, db, "u1", "a@example.com")
	if err := NoteKey(ctx, db, "u2", BrowserKey(fp('a')), now); err != nil {
		t.Fatal(err)
	}
	if d := acquire(t, db, "u2", "b@example.com"); d.Allowed || d.Reason != ReasonDevice {
		t.Fatalf("install-page browser not matched: %+v", d)
	}
}

// No fingerprint is not a penalty, and the IP alone never refuses.
func TestNoFingerprintAndSameIPAreNotRefused(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", "")
	account(t, db, "u2", "b@example.com", "")
	if d := acquire(t, db, "u1", "a@example.com"); !d.Allowed {
		t.Fatal(d)
	}
	if d := acquire(t, db, "u2", "b@example.com"); !d.Allowed {
		t.Fatalf("same IP, no fingerprint must pass: %+v", d)
	}
}

// Rule 2: a node machine holds the free slot for one account only.
func TestOneFreeNodePerMachine(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", fp('b'))
	m := MachineKey(fp('9'))
	if d := acquire(t, db, "u1", "a@example.com", m); !d.Allowed {
		t.Fatal(d)
	}
	d := acquire(t, db, "u2", "b@example.com", m)
	if d.Allowed || d.Reason != ReasonMachine || d.OtherUID != "u1" {
		t.Fatalf("second account on the machine: %+v", d)
	}
	if d := acquire(t, db, "u2", "b@example.com", MachineKey(fp('8'))); d.Allowed {
		t.Fatal("u2 now shares a machine key with u1 on record; must stay refused until review")
	}
}

// Rule 3: the same mailbox under another spelling is the same holder.
func TestNormalizedEmailIsOneHolder(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "jdoe@gmail.com", fp('a'))
	account(t, db, "u2", "j.doe+2@gmail.com", fp('b'))
	acquire(t, db, "u1", "jdoe@gmail.com")
	if d := acquire(t, db, "u2", "j.doe+2@gmail.com"); d.Allowed || d.Reason != ReasonEmail {
		t.Fatalf("gmail alias got a second free slot: %+v", d)
	}
}

// Rule 4: disposable mail gets no free benefit (review possible).
func TestDisposableGetsNoFreeBenefit(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "x@mailinator.com", fp('a'))
	if d := acquire(t, db, "u1", "x@mailinator.com"); d.Allowed || d.Reason != ReasonDisposable {
		t.Fatalf("disposable: %+v", d)
	}
}

// Rule 5: an administrator's approval overrides, denial sticks.
func TestReviewOverride(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", fp('a'))
	account(t, db, "u3", "c@example.com", fp('a'))
	acquire(t, db, "u1", "a@example.com")
	acquire(t, db, "u2", "b@example.com")
	acquire(t, db, "u3", "c@example.com")
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return now }}
	got, err := m.Perform("count", map[string]any{}, "admin")
	if err != nil || got["count"] != int64(2) {
		t.Fatalf("count %v %v", got, err)
	}
	list, err := m.Perform("list", map[string]any{}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	reviews := list["reviews"].([]any)
	r, ok := FromMap(reviews[0].(map[string]any))
	if !ok || r.OtherEmail != "a@example.com" || !r.SameIP || r.Country != "VN" {
		t.Fatalf("review row %+v %v", r, ok)
	}
	if _, err := m.Perform("decide", map[string]any{"uid": "u2", "benefit": BenefitFreeNode, "approve": true}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Perform("decide", map[string]any{"uid": "u3", "benefit": BenefitFreeNode, "approve": false}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Perform("decide", map[string]any{"uid": "u3", "benefit": BenefitFreeNode, "approve": true}, "admin"); err == nil {
		t.Fatal("a decided review must not be decided again")
	}
	if d := acquire(t, db, "u2", "b@example.com"); !d.Allowed || !d.Override {
		t.Fatalf("approved account refused: %+v", d)
	}
	if h, _ := holder(ctx, db, BenefitFreeNode, BrowserKey(fp('a'))); h != "u1" {
		t.Fatalf("override took the device from its holder: %q", h)
	}
	if d := acquire(t, db, "u3", "c@example.com"); d.Allowed || d.Reason != ReasonDenied {
		t.Fatalf("denied account: %+v", d)
	}
	if _, err := m.Perform("decide", map[string]any{"uid": "u3", "benefit": "other", "approve": true}, "admin"); err == nil {
		t.Fatal("unknown benefit accepted")
	}
}

// Rule 6: 180-day retention.
func TestRetention(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	acquire(t, db, "u1", "a@example.com")
	later := now + Retention + 1
	// No licensing tables in this store: RefreshLive skips quietly.
	if err := RefreshLive(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Purge(ctx, db, later); err != nil {
		t.Fatal(err)
	}
	if err := PurgeClaims(ctx, db, later); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"signup_devices", "account_device_keys", "free_benefit_claims"} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s kept %d rows past retention (%v)", table, n, err)
		}
	}
}

// A claim stays alive while the holder's Free tier node heartbeats and
// is purged 180 days after the node stopped.
func TestClaimLivesWhileNodeHeartbeats(t *testing.T) {
	db := fixture(t)
	for _, q := range []string{
		`CREATE TABLE central_order_licenses(order_id TEXT PRIMARY KEY,owner_id TEXT,product_ref TEXT)`,
		`CREATE TABLE instance_registrations(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,last_issued_at INTEGER)`,
		`INSERT INTO central_order_licenses VALUES('t-u1','u1','openwises-tier'),('p-u2','u2','paid')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", fp('b'))
	acquire(t, db, "u1", "a@example.com", MachineKey(fp('9')))
	acquire(t, db, "u2", "b@example.com")
	beat := now + Retention // the node still heartbeats 180 days on
	if _, err := db.Exec(`INSERT INTO instance_registrations VALUES('i1','u1','t-u1',?),('i2','u2','p-u2',?)`, beat, beat); err != nil {
		t.Fatal(err)
	}
	later := now + Retention + 10
	if err := RefreshLive(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := PurgeClaims(ctx, db, later); err != nil {
		t.Fatal(err)
	}
	if h, _ := holder(ctx, db, BenefitFreeNode, MachineKey(fp('9'))); h != "u1" {
		t.Fatalf("live free node lost its machine claim: %q", h)
	}
	if h, _ := holder(ctx, db, BenefitFreeNode, BrowserKey(fp('b'))); h != "" {
		t.Fatal("a claim without a heartbeating tier node must expire")
	}
	// 180 days after the last heartbeat the claim goes too.
	if err := RefreshLive(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := PurgeClaims(ctx, db, beat+Retention+1); err != nil {
		t.Fatal(err)
	}
	if h, _ := holder(ctx, db, BenefitFreeNode, MachineKey(fp('9'))); h != "" {
		t.Fatal("claim kept 180 days after the node stopped")
	}
}

func TestSharesDevice(t *testing.T) {
	db := fixture(t)
	account(t, db, "u1", "a@example.com", fp('a'))
	account(t, db, "u2", "b@example.com", fp('a'))
	account(t, db, "u3", "c@example.com", fp('c'))
	account(t, db, "u4", "c+2@example.com", fp('d'))
	for _, c := range []struct {
		a, b string
		want bool
	}{{"u1", "u2", true}, {"u1", "u3", false}, {"u3", "u4", true}, {"u1", "", false}} {
		got, err := SharesDevice(ctx, db, c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("SharesDevice(%s,%s) = %v %v", c.a, c.b, got, err)
		}
	}
}
