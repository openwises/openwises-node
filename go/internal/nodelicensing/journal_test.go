package licensing

import (
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testNow = int64(2_000_000_000)

type journalFixture struct {
	trust   *ReceiptTrust
	key     *ecdsa.PrivateKey
	binding *Binding
	journal *StateJournal
	dir     string
	path    string
}

// privateDir makes a 0700 directory like the Python tests do
// (tmp_path subdirectories with mode 0o700); the journal refuses anything
// looser, and t.TempDir() itself is 0755.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "priv")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newJournalFixture(t *testing.T) journalFixture {
	t.Helper()
	dir := privateDir(t)
	path := filepath.Join(dir, "heartbeat.db")
	journal, err := NewStateJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	key := p256(t)
	issuer := "https://license.example.invalid"
	trust, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{"kid-1": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return journalFixture{
		trust: trust, key: key, journal: journal, dir: dir, path: path,
		binding: &Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "license-1", InstanceID: "instance-1"},
	}
}

func (f journalFixture) issue(t *testing.T, sequence int64, challenge string, issuedAt, entitlementEnd int64) string {
	t.Helper()
	token, err := IssueReceipt(f.key, "kid-1", "https://license.example.invalid", f.binding,
		issuedAt, 3, entitlementEnd, sequence, challenge, fmt.Sprintf("receipt_%08d", sequence))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestJournalPermissions(t *testing.T) {
	base := t.TempDir()
	loose := filepath.Join(base, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStateJournal(filepath.Join(loose, "j.db")); !errors.Is(err, ErrPermission) {
		t.Fatalf("loose parent dir: %v", err)
	}
	priv := filepath.Join(base, "priv")
	if err := os.Mkdir(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(priv, "real.db")
	if err := os.WriteFile(target, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(priv, "link.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStateJournal(link); !errors.Is(err, ErrPermission) {
		t.Fatalf("symlink journal: %v", err)
	}
	looseFile := filepath.Join(priv, "loose.db")
	if err := os.WriteFile(looseFile, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStateJournal(looseFile); !errors.Is(err, ErrPermission) {
		t.Fatalf("loose journal file: %v", err)
	}
}

func TestJournalSchemaMismatch(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "bad.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE licensing_state(a TEXT, b TEXT)"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStateJournal(path); err == nil || !strings.Contains(err.Error(), "schema migration") {
		t.Fatalf("schema mismatch: %v", err)
	}
}

// Mirrors the journal half of
// tests/integration/test_instance_enrollment.py::
// test_mock_http_heartbeat_auth_to_signed_client_cache_gate (record a
// verified receipt, then the signed client cache gate allows ide.session),
// plus expiry behavior of the cached grant.
func TestJournalRecordAndCheckVerified(t *testing.T) {
	f := newJournalFixture(t)
	challenge := "challenge_00000001"
	token := f.issue(t, 1, challenge, testNow, testNow+3600)
	lease, err := f.journal.RecordVerified(token, f.trust, f.binding, testNow, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if lease.Sequence != 1 || lease.IssuedAt != testNow {
		t.Fatalf("lease = %+v", lease)
	}
	state, err := f.journal.Load(f.binding)
	if err != nil || state == nil {
		t.Fatalf("load: %v %v", err, state)
	}
	if state.Sequence != 1 || state.LastSuccessAt != testNow || state.MaxSeenAt != testNow {
		t.Fatalf("state = %+v", state)
	}
	decision := f.journal.CheckVerified("ide.session", f.trust, f.binding, testNow, 3, testNow+3600, "active")
	if !decision.Allowed {
		t.Fatalf("check_verified = %+v", decision)
	}
	// Stored receipt re-verification also succeeds directly.
	if _, err := f.journal.LoadVerified(f.trust, f.binding, testNow); err != nil {
		t.Fatalf("load_verified: %v", err)
	}
	// Recovery actions never depend on the cached grant.
	if d := f.journal.CheckVerified("account.login", f.trust, f.binding, testNow, 3, testNow+3600, "active"); !d.Allowed {
		t.Fatalf("recovery check = %+v", d)
	}
	// A stale authority revision denies with the policy reason.
	if d := f.journal.CheckVerified("ide.session", f.trust, f.binding, testNow, 4, testNow+3600, "active"); d.Allowed || d.Reason != "stale_revision" {
		t.Fatalf("revision check = %+v", d)
	}
	// After the receipt expires, the cached grant is unverified — but the
	// high-water mark still advances so a clock rollback cannot revive it.
	later := testNow + 7200
	if d := f.journal.CheckVerified("ide.session", f.trust, f.binding, later, 3, testNow+3600, "active"); d.Allowed || d.Reason != "unverified_receipt" {
		t.Fatalf("expired check = %+v", d)
	}
	state, err = f.journal.Load(f.binding)
	if err != nil || state == nil || state.MaxSeenAt != later {
		t.Fatalf("highwater after expiry: %+v err %v", state, err)
	}
}

func TestJournalReplayRejected(t *testing.T) {
	f := newJournalFixture(t)
	challenge := "challenge_00000001"
	token := f.issue(t, 1, challenge, testNow, testNow+3600)
	if _, err := f.journal.RecordVerified(token, f.trust, f.binding, testNow, challenge); err != nil {
		t.Fatal(err)
	}
	if _, err := f.journal.RecordVerified(token, f.trust, f.binding, testNow, challenge); err == nil {
		t.Fatal("replayed receipt recorded twice")
	}
}

func TestJournalPayloadFormatAndTamper(t *testing.T) {
	f := newJournalFixture(t)
	challenge := "challenge_00000001"
	token := f.issue(t, 1, challenge, testNow, testNow+3600)
	if _, err := f.journal.RecordVerified(token, f.trust, f.binding, testNow, challenge); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var payload string
	if err := db.QueryRow("SELECT payload FROM licensing_state").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	// Byte-identical to Python json.dumps(asdict(state), sort_keys=True).
	want := `{"challenge_id": "challenge_00000001", "instance_id": "instance-1", "last_success_at": 2000000000, "license_id": "license-1", "max_seen_at": 2000000000, "receipt_id": "receipt_00000001", "revision": 3, "sequence": 1}`
	if payload != want {
		t.Fatalf("payload =\n%s\nwant:\n%s", payload, want)
	}
	// A corrupted stored payload is an error, never a silent miss.
	if _, err := db.Exec("UPDATE licensing_state SET payload='{\"bogus\": 1}'"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.journal.Load(f.binding); err == nil {
		t.Fatal("corrupt payload loaded")
	}
}

func TestJournalCheckPreverifiedHighwaterOnDeny(t *testing.T) {
	f := newJournalFixture(t)
	challenge := "challenge_00000001"
	token := f.issue(t, 1, challenge, testNow, testNow+3600)
	lease, err := f.journal.RecordVerified(token, f.trust, f.binding, testNow, challenge)
	if err != nil {
		t.Fatal(err)
	}
	// Even a denied (suspended) decision persists the high-water mark.
	later := testNow + 50
	decision, err := f.journal.CheckPreverified("ide.session", f.binding, lease, later, 3, testNow+3600, "revoked")
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed || decision.Reason != "license_suspended" {
		t.Fatalf("decision = %+v", decision)
	}
	state, err := f.journal.Load(f.binding)
	if err != nil || state == nil || state.MaxSeenAt != later {
		t.Fatalf("state = %+v err %v", state, err)
	}
	// Recovery actions through the preverified path skip storage entirely.
	decision, err = f.journal.CheckPreverified("data.export", f.binding, nil, later, 3, testNow+3600, "active")
	if err != nil || !decision.Allowed || decision.Reason != "recovery_route" {
		t.Fatalf("recovery = %+v err %v", decision, err)
	}
}
