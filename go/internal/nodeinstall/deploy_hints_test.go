package nodeinstall

import "testing"

// The deploy step is where the owner agrees to listing (Kris 11-22): a
// used code leaves a pending network consent (default) and the Desktop's
// time zone hint; an explicit listing=false leaves no consent.
func TestDeployHintsConsentAndZone(t *testing.T) {
	s, _, _ := newService(t)
	for _, q := range []string{
		`CREATE TABLE instance_network_consent_pending(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,created INTEGER NOT NULL)`,
		`CREATE TABLE node_locale_hints(instance_id TEXT PRIMARY KEY,tz TEXT NOT NULL,locale TEXT NOT NULL DEFAULT '',source TEXT NOT NULL,updated INTEGER NOT NULL)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	code, _, err := s.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDeployHints(code, "Asia/Ho_Chi_Minh", "vi-VN", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code, iid); err != nil {
		t.Fatal(err)
	}
	var owner, tz, src string
	if s.DB.QueryRow(`SELECT owner_id FROM instance_network_consent_pending WHERE instance_id=?`, iid).Scan(&owner) != nil || owner != "alice" {
		t.Fatalf("consent pending: %q", owner)
	}
	if s.DB.QueryRow(`SELECT tz,source FROM node_locale_hints WHERE instance_id=?`, iid).Scan(&tz, &src) != nil || tz != "Asia/Ho_Chi_Minh" || src != "desktop" {
		t.Fatalf("hint: %q %q", tz, src)
	}

	// No hint row (old Desktop, Linux command): consent still defaults on.
	const iid2 = "1b1c2d3e-4f50-4617-8899-aabbccddeeff"
	code2, _, _ := s.Issue("alice")
	if _, err := s.Exchange(code2, iid2); err != nil {
		t.Fatal(err)
	}
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM instance_network_consent_pending WHERE instance_id=?`, iid2).Scan(&n)
	if n != 1 {
		t.Fatal("default deploy gave no listing consent")
	}

	// Explicit opt-out: no consent, and an invalid zone is dropped.
	const iid3 = "2b1c2d3e-4f50-4617-8899-aabbccddeeff"
	code3, _, _ := s.Issue("alice")
	if err := s.MarkDeployHints(code3, "Not a zone; DROP", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code3, iid3); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow(`SELECT count(*) FROM instance_network_consent_pending WHERE instance_id=?`, iid3).Scan(&n)
	if n != 0 {
		t.Fatal("listing=false still gave consent")
	}
	s.DB.QueryRow(`SELECT count(*) FROM node_locale_hints WHERE instance_id=?`, iid3).Scan(&n)
	if n != 0 {
		t.Fatal("invalid zone stored")
	}
}
