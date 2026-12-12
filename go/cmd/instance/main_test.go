package main

import (
	"flag"
	"os"
	"testing"
)

// RC5: expiring-plan mail is off unless -expiring-notices is given; the
// binary reports its source revision.
func TestDefaults(t *testing.T) {
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"instance", "-version"}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	f := flag.Lookup("expiring-notices")
	if f == nil || f.DefValue != "false" || f.Value.String() != "false" {
		t.Fatalf("expiring-notices default %+v, want false", f)
	}
	if c := flag.Lookup("enforce-cutoff"); c == nil || c.DefValue != "false" {
		t.Fatal("enforce-cutoff must default off")
	}
	for _, n := range []string{"codex-model-authority", "codex-job"} {
		if c := flag.Lookup(n); c == nil || c.DefValue != "false" {
			t.Fatalf("%s must default off", n)
		}
	}
	for _, n := range []string{"ide-own-password-job", "ide-service-job"} {
		if c := flag.Lookup(n); c == nil || c.DefValue != "" {
			t.Fatalf("%s must default off", n)
		}
	}
	if c := flag.Lookup("ide-reset-job"); c == nil || c.DefValue != "" {
		t.Fatal("ide-reset-job must default off")
	}
	if c := flag.Lookup("update-check"); c == nil || c.DefValue != "false" {
		t.Fatal("update-check must default off (one-shot mode)")
	}
	for _, n := range []string{"admins", "turnstile-disable"} {
		if c := flag.Lookup(n); c == nil || c.DefValue != "false" {
			t.Fatalf("%s must default off (one-shot mode)", n)
		}
	}
	if c := flag.Lookup("admin-reset"); c == nil || c.DefValue != "" {
		t.Fatal("admin-reset must default off (one-shot mode)")
	}
	if c := flag.Lookup("feature-recheck"); c == nil || c.DefValue != "5m0s" {
		t.Fatalf("feature-recheck default %v", c)
	}
	if SourceRevision() == "" {
		t.Fatal("empty revision")
	}
	sourceRevision = "abc123"
	defer func() { sourceRevision = "" }()
	if SourceRevision() != "abc123" {
		t.Fatal("ldflags revision ignored")
	}
}
