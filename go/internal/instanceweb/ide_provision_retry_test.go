package instanceweb

import (
	"context"
	"testing"
)

func TestIDERetryBackoff(t *testing.T) {
	for n, want := range map[int]int64{0: 0, 1: 60, 2: 120, 3: 240, 4: 480, 5: 960, 6: 960} {
		if got := ideRetryBackoff(n); got != want {
			t.Fatalf("backoff(%d) = %d want %d", n, got, want)
		}
	}
}

// A user whose IDE provision failed (and has no IDE) is a retry candidate;
// one that was provisioned after the failure, or has an IDE, is not.
func TestIDERetryCandidates(t *testing.T) {
	a := deleteApp(t) // users 41 'probe' (ide_access) and 42 'keeper' (ide_access)
	ctx := context.Background()
	for _, q := range []string{
		"INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(43,'needs','','active',1,9999999999,'x',1),(44,'healed','','active',1,9999999999,'x',1)",
		"INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES('system','ide.provision_failed','needs','x',100),('system','ide.provision_failed','needs','x',200)",
		"INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES('system','ide.provision_failed','healed','x',100),('system','ide.provisioned','healed','u',150)",
		"INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES('system','ide.provision_failed','probe','x',100)",
	} {
		if _, err := a.Store.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	cands, err := a.ideRetryCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].username != "needs" || cands[0].failures != 2 || cands[0].last != 200 {
		t.Fatalf("candidates %+v", cands)
	}
}
