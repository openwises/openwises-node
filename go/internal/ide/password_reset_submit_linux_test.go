//go:build linux

package ide

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

type resetCallerProgram struct{ path, digest string }

func buildResetCallerProgram(t *testing.T) resetCallerProgram {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "TestPasswordResetProgram-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	path, digest := provisionJobTestProgram(t, dir, "ide-password-reset-job")
	return resetCallerProgram{path, digest}
}
func resetCallerFixture(t *testing.T, program resetCallerProgram) (*PasswordResetJobCaller, *resetJobEnv, *int) {
	t.Helper()
	e := newResetJobEnv(t)
	calls := new(int)
	auth := func(ctx context.Context, id int64, name, actor string) (PasswordResetSessionData, error) {
		*calls++
		if id != 1 || name != "alice" || actor != "admin" {
			return PasswordResetSessionData{}, ErrAdminResetAuthorization
		}
		a := PasswordResetJobAuthContext{db: e.f.e.db, directory: e.f.e.configDir, owner: e.f.e.home.UID, now: func() int64 { return 100 }}
		if err := a.RequireCurrentAdmin(ctx, 7, "admin", 3); err != nil {
			return PasswordResetSessionData{}, err
		}
		// Recorded request-owned DATA only. Actual signed-session verification is
		// separately tested in the new command, not forged as a library permit.
		return PasswordResetSessionData{AdminID: 7, AdminRevision: 3, Cookie: "synthetic-existing-session", CSRF: "synthetic-existing-csrf"}, nil
	}
	p, err := NewPasswordResetJobCaller(e.f.s.Service, e.f.e.db, &PasswordResetJobCallerOptions{Enabled: true, JobPath: program.path, JobSHA256: program.digest, ConfigPath: e.path, Authorize: auth})
	if err != nil {
		t.Fatal(err)
	}
	p.uid = func() int { return e.f.e.home.UID }
	return p, e, calls
}
func resetReplyBytes(t *testing.T, r PasswordResetJobResult, err error) []byte {
	t.Helper()
	a := r.Result()
	v := passwordResetReply{Protocol: PasswordResetJobProtocol, UserID: a.UserID(), Port: a.Port(), Attempted: a.Attempted(), Changed: a.ConfigChanged(), Stored: a.Stored(), Restarted: a.Restarted(), Unknown: a.OutcomeUnknown(), Cleanup: r.CleanupPending()}
	if err == nil {
		v.Password = a.TemporaryPassword()
	} else {
		v.Error = "reset_job_incomplete"
	}
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestPasswordResetCallerActualDurableReadback(t *testing.T) {
	program := buildResetCallerProgram(t)
	p, e, authCalls := resetCallerFixture(t, program)
	runs := 0
	p.run = func(ctx context.Context, path string, args []string, auth []byte) ([]byte, int, bool, bool, bool) {
		runs++
		if path != program.path || strings.Contains(strings.Join(args, " "), "synthetic-existing") {
			t.Fatal("credential in argv")
		}
		var wire map[string]any
		if json.Unmarshal(auth, &wire) != nil || len(wire) != 4 || wire["admin_id"] != float64(7) || wire["admin_rev"] != float64(3) {
			t.Fatal("missing explicit request ID/revision binding")
		}
		// Real SQLite/crypto/resetter + recorded authorization/restart. This is not
		// actual sudo execution or an HTTP-session integration acceptance.
		r, err := runPasswordResetJob(ctx, e.path, 1, "alice", "admin", e.authorize, e.deps)
		code := 0
		if err != nil {
			code = 1
		}
		return resetReplyBytes(t, r, err), code, true, false, false
	}
	r, err := p.Reset(context.Background(), 1, "alice", "admin")
	if err != nil || !r.Result().Stored() || !r.Result().Restarted() || r.Result().TemporaryPassword() == "" || runs != 1 || *authCalls != 3 {
		t.Fatal("actual durable caller readback", r, err, runs, *authCalls)
	}
	hash, _, _ := adminResetStored(t, e.f)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(r.Result().TemporaryPassword())) != nil {
		t.Fatal("caller accepted fake password")
	}
}
func TestPasswordResetCallerNeverTrustsUnknownOrFlags(t *testing.T) {
	program := buildResetCallerProgram(t)
	for _, kind := range []string{"no-start", "unknown", "forged-success", "extra-field", "restart-failure", "revoked-after-result"} {
		t.Run(kind, func(t *testing.T) {
			p, e, _ := resetCallerFixture(t, program)
			runs := 0
			p.run = func(ctx context.Context, _ string, _ []string, _ []byte) ([]byte, int, bool, bool, bool) {
				runs++
				switch kind {
				case "no-start":
					return nil, -1, false, false, false
				case "unknown":
					return nil, -1, true, true, true
				case "forged-success":
					return resetReplyBytes(t, PasswordResetJobResult{result: AdminPasswordResetResult{userID: 1, port: 19001, attempted: true, stored: true, restarted: true, password: "SyntheticFake123"}}, nil), 0, true, false, false
				case "extra-field":
					raw := resetReplyBytes(t, PasswordResetJobResult{result: AdminPasswordResetResult{userID: 1}}, ErrConfiguration)
					raw = append(raw[:len(raw)-1], []byte(`,"accepted":true}`)...)
					return raw, 1, true, false, false
				}
				if kind == "restart-failure" {
					e.f.host.fail = true
				}
				r, err := runPasswordResetJob(ctx, e.path, 1, "alice", "admin", e.authorize, e.deps)
				code := 0
				if err != nil {
					code = 1
				}
				if kind == "revoked-after-result" {
					bootstrapExec(t, e.f.e.db, `UPDATE main.admin_recovery_accounts SET revision=4`)
				}
				return resetReplyBytes(t, r, err), code, true, false, false
			}
			r, err := p.Reset(context.Background(), 1, "alice", "admin")
			if err == nil || r.Result().TemporaryPassword() != "" || runs != 1 {
				t.Fatal("unknown/flags caused password or auto retry", r, err, runs)
			}
			if kind == "restart-failure" && !errors.Is(err, ErrAdminResetStartPending) {
				t.Fatal("saved/pending misclassified", err)
			}
			if kind == "unknown" && (!r.Result().OutcomeUnknown() || !r.CleanupPending()) {
				t.Fatal("lost transport certainty was invented")
			}
		})
	}
}
func TestPasswordResetCallerAuthAndStrictTransportBoundary(t *testing.T) {
	p, err := NewPasswordResetJobCaller(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Reset(context.Background(), 1, "alice", "admin"); !errors.Is(err, ErrDisabled) {
		t.Fatal("OFF did IO")
	}
	if _, err = NewPasswordResetJobCaller(nil, nil, &PasswordResetJobCallerOptions{Enabled: true}); !errors.Is(err, ErrAdminResetAuthorization) {
		t.Fatal("nil auth became success")
	}
	good := passwordResetReply{Protocol: PasswordResetJobProtocol, UserID: 1, Port: 19001, Attempted: true, Stored: true, Restarted: true, Password: "SyntheticOnly123"}
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{append(append([]byte{}, raw...), []byte(`{}`)...), []byte(`{}`), []byte(`null`), []byte(`{"protocol":"x","user_id":1}`)} {
		if _, err = decodePasswordResetReply(b, 0, 1); err == nil {
			t.Fatal("unframed/incomplete reply accepted")
		}
	}
	if _, err = decodePasswordResetReply(raw, 1, 1); err == nil {
		t.Fatal("failure code carried success password")
	}
	if validResetSessionData(PasswordResetSessionData{AdminID: 7, AdminRevision: -1, Cookie: "c", CSRF: "x"}) {
		t.Fatal("bad revision DATA")
	}
}

func TestPasswordResetCallerLiteralCommandWire(t *testing.T) {
	raw := []byte(`{"protocol":"openwises-ide-password-reset-job-v1","user_id":1,"port":19001,"attempted":true,"config_changed":true,"stored":true,"restarted":true,"outcome_unknown":false,"cleanup_pending":false,"password":"SyntheticWire123"}`)
	r, err := decodePasswordResetReply(raw, 0, 1)
	if err != nil || r.Result().TemporaryPassword() != "SyntheticWire123" {
		t.Fatal("actual command password field refused", err)
	}
}

func TestPasswordResetCallerRejectsUnchangedTemporaryCredential(t *testing.T) {
	program := buildResetCallerProgram(t)
	p, e, _ := resetCallerFixture(t, program)
	oldPassword := "PriorSyntheticTemp123"
	oldHash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), 12)
	if err != nil {
		t.Fatal(err)
	}
	key, err := readProvisionJobCrypto(e.f.e.configDir, e.f.e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	oldCipher, err := key.encrypt(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.f.e.db.Exec(`UPDATE main.ide_access SET pw_hash=?,secret_enc=?,temp=1,updated_at=99 WHERE user_id=1`, string(oldHash), oldCipher); err != nil {
		t.Fatal(err)
	}
	runs := 0
	p.run = func(context.Context, string, []string, []byte) ([]byte, int, bool, bool, bool) {
		runs++
		// No SQL/FS/restart occurs: this is a stale success receipt carrying the
		// still-valid previous temporary password, not a fresh reset.
		return resetReplyBytes(t, PasswordResetJobResult{result: AdminPasswordResetResult{userID: 1, port: 19001, attempted: true, stored: true, restarted: true, password: oldPassword}}, nil), 0, true, false, false
	}
	r, err := p.Reset(context.Background(), 1, "alice", "admin")
	if !errors.Is(err, ErrAdminResetUnknown) || r.Result().TemporaryPassword() != "" || runs != 1 {
		t.Fatal("unchanged prior temporary credential was accepted as a new reset", r, err)
	}
	hash, cipher, temp := adminResetStored(t, e.f)
	if hash != string(oldHash) || string(cipher) != string(oldCipher) || temp != 1 {
		t.Fatal("negative control changed private stored credentials")
	}
}
