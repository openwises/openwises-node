package nodeconfig

import "testing"

func TestRotateSSOChangesOnlyThatNodeAndBumpsRev(t *testing.T) {
	s := testService(t)
	for _, q := range []string{
		`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,prices,seeded,updated) VALUES('inst-a',4,4,1,1,'old-a','',0,1)`,
		`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,prices,seeded,updated) VALUES('inst-b',2,2,1,1,'old-b','',0,1)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rev, err := s.RotateSSO("inst-a")
	if err != nil || rev != 5 {
		t.Fatalf("rotate: rev %d err %v", rev, err)
	}
	var a, b string
	var ra, rb int64
	_ = s.DB.QueryRow(`SELECT sso_secret,rev FROM node_config WHERE instance_id='inst-a'`).Scan(&a, &ra)
	_ = s.DB.QueryRow(`SELECT sso_secret,rev FROM node_config WHERE instance_id='inst-b'`).Scan(&b, &rb)
	if a == "old-a" || len(a) != 64 || ra != 5 || b != "old-b" || rb != 2 {
		t.Fatalf("secrets/revs a=%d/%d b=%q/%d", len(a), ra, b, rb)
	}
	if rev2, _ := s.RotateSSO("inst-a"); rev2 != 6 {
		t.Fatalf("second rotation rev %d", rev2)
	}
	var a2 string
	_ = s.DB.QueryRow(`SELECT sso_secret FROM node_config WHERE instance_id='inst-a'`).Scan(&a2)
	if a2 == a {
		t.Fatal("second rotation reused the secret")
	}
	if _, err := s.RotateSSO("inst-none"); err != ErrNoNodeConfig {
		t.Fatalf("missing node: %v", err)
	}
	if _, err := s.RotateSSO("bad id"); err == nil {
		t.Fatal("invalid id accepted")
	}
}
