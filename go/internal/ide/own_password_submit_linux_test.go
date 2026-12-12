//go:build linux

package ide

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func ownCallerProgram(t *testing.T) resetCallerProgram {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "TestOwnPasswordProgram-")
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
	path, digest := provisionJobTestProgram(t, dir, "ide-own-password-job")
	return resetCallerProgram{path, digest}
}
func ownCallerFixture(t *testing.T, program resetCallerProgram, password string) (*OwnPasswordJobCaller, *ownJobEnv) {
	t.Helper()
	e := newOwnJobEnv(t)
	auth := func(ctx context.Context, id int64, name string) (OwnPasswordRequestData, error) {
		a := OwnPasswordJobAuthContext{db: e.f.e.db}
		if err := a.RequireCurrentUser(ctx, id, name, e.revision, e.portalPassword); err != nil {
			return OwnPasswordRequestData{}, err
		}
		return OwnPasswordRequestData{UserID: id, Cookie: "synthetic-session-value", CSRF: "synthetic-csrf-value", PasswordRevision: e.revision, AccountPassword: e.portalPassword, NewPassword: password, NewConfirm: password}, nil
	}
	p, err := NewOwnPasswordJobCaller(e.f.s.Service, e.f.e.db, &OwnPasswordJobCallerOptions{Enabled: true, JobPath: program.path, JobSHA256: program.digest, ConfigPath: e.path, Authorize: auth})
	if err != nil {
		t.Fatal(err)
	}
	p.uid = func() int { return e.f.e.home.UID }
	return p, e
}
func ownReplyBytes(t *testing.T, r OwnPasswordJobResult, err error) []byte {
	t.Helper()
	v := ownPasswordReply{Protocol: OwnPasswordJobProtocol, UserID: r.UserID(), Port: r.Port(), Attempted: r.Attempted(), Stored: r.Stored(), Restarted: r.Restarted(), Unknown: r.OutcomeUnknown(), Cleanup: r.CleanupPending(), Failure: r.FailureCode()}
	if err != nil {
		v.Error = "own_password_job_incomplete"
	}
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestOwnPasswordCallerActualReadbackAndStaleNoop(t *testing.T) {
	program := ownCallerProgram(t)
	for _, kind := range []string{"actual-write", "old-same-password-success", "unknown", "restart-pending"} {
		t.Run(kind, func(t *testing.T) {
			password := "ChosenPrivate42"
			p, e := ownCallerFixture(t, program, password)
			runs := 0
			if kind == "old-same-password-success" {
				h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = e.f.e.db.Exec(`UPDATE main.ide_access SET pw_hash=?,secret_enc=NULL,temp=0`, string(h)); err != nil {
					t.Fatal(err)
				}
			}
			p.run = func(ctx context.Context, _ string, args []string, auth []byte) ([]byte, int, bool, bool, bool) {
				runs++
				if len(args) != 6 {
					t.Fatal("password/credentials entered argv")
				}
				var packet map[string]any
				if json.Unmarshal(auth, &packet) != nil || len(packet) != 7 || packet["new_password"] != password || packet["account_password"] != e.portalPassword {
					t.Fatal("request binding packet")
				}
				if kind == "unknown" {
					return nil, -1, true, true, true
				}
				if kind == "old-same-password-success" {
					return ownReplyBytes(t, OwnPasswordJobResult{userID: 1, port: 19001, attempted: true, stored: true, restarted: true}, nil), 0, true, false, false
				}
				if kind == "restart-pending" {
					e.f.host.fail = true
				}
				r, err := runOwnPasswordJob(ctx, e.path, 1, "alice", password, e.authorize, e.deps)
				code := 0
				if err != nil {
					code = 1
				}
				return ownReplyBytes(t, r, err), code, true, false, false
			}
			r, err := p.SetOwnPassword(context.Background(), 1, "alice", password)
			if runs != 1 {
				t.Fatal("auto replay")
			}
			if kind == "actual-write" {
				if err != nil || !r.Stored() || !r.Restarted() {
					t.Fatal("real readback failed", r, err)
				}
			} else if kind == "restart-pending" {
				if !errors.Is(err, ErrPasswordRestartPending) || !r.Stored() {
					t.Fatal("pending lost", r, err)
				}
			} else if !errors.Is(err, ErrPasswordOutcomeUnknown) || !r.OutcomeUnknown() {
				t.Fatal("no-op/unknown became fresh success", r, err)
			}
		})
	}
}
func TestOwnPasswordCallerDefaultOFFAndCredentialFreeReply(t *testing.T) {
	p, err := NewOwnPasswordJobCaller(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.SetOwnPassword(context.Background(), 1, "alice", "ChosenPrivate42"); !errors.Is(err, ErrDisabled) {
		t.Fatal("OFF did I/O")
	}
	if _, err = NewOwnPasswordJobCaller(nil, nil, &OwnPasswordJobCallerOptions{Enabled: true}); !errors.Is(err, ErrPasswordReauthentication) {
		t.Fatal("nil auth succeeded")
	}
	raw := []byte(`{"protocol":"openwises-ide-own-password-job-v1","user_id":1,"port":19001,"attempted":true,"stored":true,"restarted":true,"outcome_unknown":false,"cleanup_pending":false,"failure":""}`)
	if _, err = decodeOwnPasswordReply(raw, 0, 1); err != nil {
		t.Fatal("actual command wire rejected", err)
	}
	bad := append(raw[:len(raw)-1], []byte(`,"password":"MUST-NOT-RETURN"}`)...)
	if _, err = decodeOwnPasswordReply(bad, 0, 1); err == nil {
		t.Fatal("credential-bearing reply accepted")
	}
}

func TestOwnPasswordCallerRejectsUnchangedStoredPendingReceipt(t *testing.T) {
	program := ownCallerProgram(t)
	password := "PriorSelfChosen42"
	p, e := ownCallerFixture(t, program, password)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.f.e.db.Exec(`UPDATE main.ide_access SET pw_hash=?,secret_enc=NULL,temp=0,updated_at=99`, string(hash)); err != nil {
		t.Fatal(err)
	}
	runs := 0
	p.run = func(context.Context, string, []string, []byte) ([]byte, int, bool, bool, bool) {
		runs++
		// A structurally consistent pending receipt, but no actual reset/write.
		r := OwnPasswordJobResult{userID: 1, port: 19001, attempted: true, stored: true, restarted: false, failure: "restart_pending"}
		return ownReplyBytes(t, r, ErrPasswordRestartPending), 1, true, false, false
	}
	r, err := p.SetOwnPassword(context.Background(), 1, "alice", password)
	if !errors.Is(err, ErrPasswordOutcomeUnknown) || !r.OutcomeUnknown() || runs != 1 {
		t.Fatal("unchanged stored/pending receipt was accepted as durable reset", r, err)
	}
	current, cipher, temp := adminResetStored(t, e.f)
	if current != string(hash) || len(cipher) != 0 || temp != 0 {
		t.Fatal("negative receipt control changed stored credentials")
	}
}
