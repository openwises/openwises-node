package identity

// Go translations of platform/tests/test_desktop_pairing_store.py.
// Synthetic accounts, keys and grants only, mirroring the Python fixture:
// a temp-file SQLite database, a fixed clock starting at 2000000000, two
// synthetic accounts and an audit table fed by the injected audit hook.

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const testNow = int64(2000000000)
const testSiteA = "6d7b5f68-69d2-4d27-bb39-2d105a2143ca"
const testSiteB = "9c4e1a3a-3bd1-4e52-a895-92ed5938b9ab"

var testRateKey = []byte("MOCK-RATE-CONTEXT-ONLY-32-BYTES!!!!")

type storeTestEnv struct {
	store    *Store
	path     string
	clock    *int64
	accounts map[any]*Account
	factory  func() (*sql.DB, error)
	auditFn  AuditFunc
	jkt      string
	proofSeq atomic.Int64
}

func int64p(v int64) *int64 { return &v }

func newStoreTestEnv(t *testing.T, requireConsent bool) *storeTestEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mock-only.db")
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	}
	raw, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("CREATE TABLE audit(kind TEXT,device TEXT,user_id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	clock := new(int64)
	*clock = testNow
	accounts := map[any]*Account{
		int64(1): {Subject: "subject-one", Status: "active", ExpiresAt: int64p(testNow + 3600),
			PasswordStamp: "MOCK-STAMP", AIEntitled: true, WorkspaceEntitled: false, PlanName: "Mock plan"},
		int64(2): {Subject: "subject-two", Status: "active", ExpiresAt: int64p(testNow + 3600),
			PasswordStamp: "OTHER-MOCK-STAMP", AIEntitled: true, WorkspaceEntitled: true, PlanName: "Other plan"},
	}
	auditFn := func(c *Conn, kind, device string, userID any) error {
		_, err := c.Exec("INSERT INTO audit VALUES(?,?,?)", kind, device, userID)
		return err
	}
	env := &storeTestEnv{path: path, clock: clock, accounts: accounts, factory: factory, auditFn: auditFn}
	env.store = env.buildStore(t, "https://a.mock.test", testSiteA, requireConsent, DesktopProfile)
	env.jkt = B64([]byte("synthetic-device-public-material"))
	if len(env.jkt) == 0 {
		t.Fatal("empty jkt")
	}
	return env
}

func (e *storeTestEnv) buildStore(t *testing.T, origin, site string, requireConsent bool, profile *ProtocolProfile) *Store {
	t.Helper()
	store, err := NewStore(StoreConfig{
		DB: e.factory, Now: func() int64 { return *e.clock },
		LoadAccount: func(c *Conn, uid any) (*Account, error) { return e.accounts[uid], nil },
		Audit:       e.auditFn, Origin: origin, SiteID: site, RateKey: testRateKey,
		RequireSiteConsent: &requireConsent, Profile: profile,
		// OPENWISES_TEST_IDENTITY_SHARED=1 reruns the suite on one long-lived handle.
		SharedHandle: os.Getenv("OPENWISES_TEST_IDENTITY_SHARED") == "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (e *storeTestEnv) parameters(workspace bool) map[string]any {
	challenge, err := Challenge(strings.Repeat("a", 43))
	if err != nil {
		panic(err)
	}
	scope := "profile billing ai:chat"
	if workspace {
		scope += " workspace:remote"
	}
	return map[string]any{
		"client_id": ClientID, "redirect_uri": Callback,
		"code_challenge_method": "S256", "code_challenge": challenge,
		"state": "synthetic_state_" + strings.Repeat("x", 16), "dpop_jkt": e.jkt,
		"scope": scope,
	}
}

func (e *storeTestEnv) proof() *Proof { return e.proofFor(e.jkt) }

func (e *storeTestEnv) proofFor(jkt string) *Proof {
	n := e.proofSeq.Add(1)
	return &Proof{Thumbprint: jkt, JTI: fmt.Sprintf("synthetic-proof-%06d", n), IssuedAt: *e.clock}
}

var consentSeq int

func nextConsent() string {
	consentSeq++
	return fmt.Sprintf("consent-%026d", consentSeq)
}

func (e *storeTestEnv) exchange(store *Store, code string, proof *Proof) (*TokenResult, error) {
	return store.Exchange(code, strings.Repeat("a", 43), ClientID, Callback, proof)
}

func (e *storeTestEnv) connected(t *testing.T, workspace bool) (*IssueResult, *TokenResult) {
	t.Helper()
	issued, err := e.store.Issue(int64(1), e.parameters(workspace), nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	grant, err := e.exchange(e.store, issued.Code, e.proof())
	if err != nil {
		t.Fatal(err)
	}
	return issued, grant
}

func (e *storeTestEnv) auditKinds(t *testing.T) []string {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	rows, err := raw.Query("SELECT kind FROM audit ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var kinds []string
	for rows.Next() {
		var kind string
		if err := rows.Scan(&kind); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, kind)
	}
	return kinds
}

func (e *storeTestEnv) queryInt(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var value int64
	if err := raw.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func (e *storeTestEnv) dump(t *testing.T) string {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	tables, err := raw.Query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	_ = tables.Close()
	var out strings.Builder
	for _, name := range names {
		rows, err := raw.Query("SELECT * FROM " + name)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s %v\n", name, vals)
		}
		_ = rows.Close()
	}
	return out.String()
}

func wantPairing(t *testing.T, err error, code string) *PairingError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected PairingError %s, got success", code)
	}
	pe, ok := err.(*PairingError)
	if !ok {
		t.Fatalf("expected PairingError %s, got %T (%v)", code, err, err)
	}
	if code != "" && pe.Code != code {
		t.Fatalf("expected code %s, got %s", code, pe.Code)
	}
	return pe
}

func TestStoreContainsOnlyDigestsAndAudit(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, grant := env.connected(t, false)
	if grant.Site != "https://a.mock.test" || grant.SiteID != testSiteA ||
		grant.Subject != "subject-one" || grant.TokenType != "DPoP" {
		t.Fatalf("grant identity wrong: %+v", grant)
	}
	if grant.ExpiresAt != (testNow+300)*1000 {
		t.Fatalf("grant expires_at %d", grant.ExpiresAt)
	}
	dump := env.dump(t)
	for _, raw := range []string{issued.Code, grant.AccessToken, grant.RefreshToken, strings.Repeat("a", 43)} {
		if strings.Contains(dump, raw) {
			t.Fatalf("raw secret %q present in database dump", raw)
		}
	}
	kinds := env.auditKinds(t)
	if len(kinds) != 2 || kinds[0] != "consent" || kinds[1] != "connected" {
		t.Fatalf("audit kinds %v", kinds)
	}
}

func TestWrongVerifierOrWrongDeviceCannotConsumeCode(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, err := env.store.Issue(int64(1), env.parameters(false), nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.store.Exchange(issued.Code, strings.Repeat("b", 43), ClientID, Callback, env.proof())
	wantPairing(t, err, "")
	_, err = env.exchange(env.store, issued.Code, env.proofFor(B64([]byte(strings.Repeat("z", 32)))))
	wantPairing(t, err, "")
	grant, err := env.exchange(env.store, issued.Code, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if grant.Subject != "subject-one" {
		t.Fatalf("subject %q", grant.Subject)
	}
}

func TestCodeReuseIsSingleUseAndRevokesFamily(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, grant := env.connected(t, false)
	_, err := env.exchange(env.store, issued.Code, env.proof())
	wantPairing(t, err, "invalid_grant")
	_, err = env.store.Status(grant.AccessToken, env.proof())
	wantPairing(t, err, "device_revoked")
	if got := env.queryInt(t, "SELECT revoked_at FROM desktop_devices WHERE id=?", issued.DeviceID); got != testNow {
		t.Fatalf("revoked_at %d", got)
	}
}

func TestCodeExpiryHasNoTokenResult(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, err := env.store.Issue(int64(1), env.parameters(false), nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	*env.clock += 181
	_, err = env.exchange(env.store, issued.Code, env.proof())
	wantPairing(t, err, "invalid_grant")
	if got := env.queryInt(t, "SELECT COUNT(*) FROM desktop_tokens"); got != 0 {
		t.Fatalf("tokens %d", got)
	}
}

func TestAccessExpiryRefreshRotationAndReplayRevocation(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, first := env.connected(t, false)
	*env.clock += 301
	_, err := env.store.Status(first.AccessToken, env.proof())
	wantPairing(t, err, "invalid_token")
	second, err := env.store.Refresh(first.RefreshToken, ClientID, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh token did not rotate")
	}
	status, err := env.store.Status(second.AccessToken, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if status.Subject != "subject-one" {
		t.Fatalf("subject %q", status.Subject)
	}
	_, err = env.store.Refresh(first.RefreshToken, ClientID, env.proof())
	wantPairing(t, err, "invalid_grant")
	_, err = env.store.Status(second.AccessToken, env.proof())
	wantPairing(t, err, "device_revoked")
}

func TestRefreshAbsoluteLifetimeDoesNotSlide(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, first := env.connected(t, false)
	expiry := env.queryInt(t, "SELECT expires_at FROM desktop_devices")
	*env.clock += 20 * 86400
	second, err := env.store.Refresh(first.RefreshToken, ClientID, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if got := env.queryInt(t, "SELECT expires_at FROM desktop_tokens WHERE kind='refresh' ORDER BY rowid DESC LIMIT 1"); got != expiry {
		t.Fatalf("refresh expiry slid: %d != %d", got, expiry)
	}
	*env.clock = expiry + 1
	_, err = env.store.Refresh(second.RefreshToken, ClientID, env.proof())
	wantPairing(t, err, "invalid_grant")
}

func TestSiteAndUserIsolation(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, grant := env.connected(t, false)
	other := env.buildStore(t, "https://private-b.mock.test", testSiteB, false, DesktopProfile)
	if err := other.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, err := other.Status(grant.AccessToken, env.proof())
	wantPairing(t, err, "")
	_, err = other.Refresh(grant.RefreshToken, ClientID, env.proof())
	wantPairing(t, err, "")
	if err := env.store.RevokeOwner(issued.DeviceID, int64(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Status(grant.AccessToken, env.proof()); err != nil {
		t.Fatalf("other owner's revoke took effect: %v", err)
	}
	if err := env.store.RevokeOwner(issued.DeviceID, int64(1)); err != nil {
		t.Fatal(err)
	}
	_, err = env.store.Status(grant.AccessToken, env.proof())
	wantPairing(t, err, "device_revoked")
}

func TestExpiredPlanKeepsIdentityAndRefreshButDeniesAI(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	expired := *env.accounts[int64(1)]
	expired.ExpiresAt = int64p(testNow + 30)
	env.accounts[int64(1)] = &expired
	_, first := env.connected(t, true)
	*env.clock += 31
	_, err := env.store.Authorize(first.AccessToken, env.proof(), "ai:chat", false)
	pe := wantPairing(t, err, "plan_expired")
	if pe.Status != 403 {
		t.Fatalf("plan_expired status %d", pe.Status)
	}
	status, err := env.store.Status(first.AccessToken, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if !status.Plan.Expired || status.Balance != nil ||
		status.Entitlements.AIChat || status.Entitlements.RemoteWorkspace {
		t.Fatalf("status %+v", status)
	}
	second, err := env.store.Refresh(first.RefreshToken, ClientID, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Authorize(second.AccessToken, env.proof(), "billing", false); err != nil {
		t.Fatal(err)
	}
	renewed := *env.accounts[int64(1)]
	renewed.ExpiresAt = int64p(*env.clock + 3600)
	env.accounts[int64(1)] = &renewed
	if _, err := env.store.Authorize(second.AccessToken, env.proof(), "ai:chat", false); err != nil {
		t.Fatal(err)
	}
}

func TestAIDoesNotRequireSSHAndWorkspaceDoes(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, grant := env.connected(t, true)
	if _, err := env.store.Authorize(grant.AccessToken, env.proof(), "ai:chat", false); err != nil {
		t.Fatal(err)
	}
	_, err := env.store.Authorize(grant.AccessToken, env.proof(), "workspace:remote", false)
	wantPairing(t, err, "ssh_not_allowed")
}

func TestIdentityChangesRevokePersistently(t *testing.T) {
	for _, change := range []string{"password", "suspended", "deleted"} {
		t.Run(change, func(t *testing.T) {
			env := newStoreTestEnv(t, false)
			if err := env.store.Initialize(); err != nil {
				t.Fatal(err)
			}
			_, grant := env.connected(t, false)
			switch change {
			case "password":
				mutated := *env.accounts[int64(1)]
				mutated.PasswordStamp = "NEW-MOCK-STAMP"
				env.accounts[int64(1)] = &mutated
			case "suspended":
				mutated := *env.accounts[int64(1)]
				mutated.Status = "suspended"
				env.accounts[int64(1)] = &mutated
			case "deleted":
				delete(env.accounts, int64(1))
			}
			_, err := env.store.Status(grant.AccessToken, env.proof())
			wantPairing(t, err, "device_revoked")
			if got := env.queryInt(t, "SELECT revoked_at FROM desktop_devices"); got != testNow {
				t.Fatalf("revoked_at %d", got)
			}
		})
	}
}

func TestUnavailableAccountCannotAuthorize(t *testing.T) {
	for _, status := range []string{"invited", "suspended"} {
		t.Run(status, func(t *testing.T) {
			env := newStoreTestEnv(t, false)
			if err := env.store.Initialize(); err != nil {
				t.Fatal(err)
			}
			mutated := *env.accounts[int64(1)]
			mutated.Status = status
			env.accounts[int64(1)] = &mutated
			_, err := env.store.Issue(int64(1), env.parameters(false), nextConsent())
			wantPairing(t, err, "account_inactive")
			if got := env.queryInt(t, "SELECT COUNT(*) FROM desktop_devices"); got != 0 {
				t.Fatalf("devices %d", got)
			}
		})
	}
}

func TestReplayedProofRejectedEvenAfterFailedExchange(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, err := env.store.Issue(int64(1), env.parameters(false), nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	same := env.proof()
	_, err = env.store.Exchange(issued.Code, strings.Repeat("b", 43), ClientID, Callback, same)
	wantPairing(t, err, "")
	_, err = env.exchange(env.store, issued.Code, same)
	wantPairing(t, err, "invalid_dpop_proof")
	if _, err := env.exchange(env.store, issued.Code, env.proof()); err != nil {
		t.Fatal(err)
	}
}

func TestRateLimitCountsFailuresAndRecovers(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := env.store.Limit("token", "synthetic-peer"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	err := env.store.Limit("token", "synthetic-peer")
	pe := wantPairing(t, err, "slow_down")
	if pe.Status != 429 {
		t.Fatalf("slow_down status %d", pe.Status)
	}
	if strings.Contains(env.dump(t), "synthetic-peer") {
		t.Fatal("raw peer present in rate-limit storage")
	}
	*env.clock += 61
	if err := env.store.Limit("token", "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentExchangeHasOneIssuanceOnly(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	issued, err := env.store.Issue(int64(1), env.parameters(false), nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	results := make([]*TokenResult, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			grant, err := env.exchange(env.store, issued.Code, env.proof())
			if err == nil {
				results[i] = grant
			}
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, r := range results {
		if r != nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes %d", successes)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM audit WHERE kind='connected'"); got != 1 {
		t.Fatalf("connected audits %d", got)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM desktop_tokens WHERE kind='refresh'"); got != 1 {
		t.Fatalf("refresh tokens %d", got)
	}
}

func TestRevokeAllowsExpiredAccessOnlyForRevocation(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, grant := env.connected(t, false)
	*env.clock += 301
	if err := env.store.Revoke(grant.AccessToken, env.proof()); err != nil {
		t.Fatal(err)
	}
	_, err := env.store.Refresh(grant.RefreshToken, ClientID, env.proof())
	wantPairing(t, err, "")
}

func TestConsentSubmitAndCancelAreSingleUse(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	nonce := nextConsent()
	if _, err := env.store.Issue(int64(1), env.parameters(false), nonce); err != nil {
		t.Fatal(err)
	}
	_, err := env.store.Issue(int64(1), env.parameters(false), nonce)
	wantPairing(t, err, "consent_used")
	denied := nextConsent()
	if err := env.store.Cancel(int64(1), denied); err != nil {
		t.Fatal(err)
	}
	_, err = env.store.Issue(int64(1), env.parameters(false), denied)
	wantPairing(t, err, "consent_used")
	if got := env.queryInt(t, "SELECT COUNT(*) FROM desktop_devices"); got != 1 {
		t.Fatalf("devices %d", got)
	}
}
