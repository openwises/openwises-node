package identity

// Protocol-level checks not covered by the golden fixtures: profile
// pinning, UUID shape and the fixed client constants.

import (
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestProfilesArePinned(t *testing.T) {
	if DesktopProfile.ClientID != legacybrand.Word+"-desktop" || DesktopProfile.Callback != "com."+legacybrand.Word+".desktop:/connect" {
		t.Fatal("desktop profile constants drifted")
	}
	if InstanceProfile.ClientID != legacybrand.Word+"-instance-agent" ||
		InstanceProfile.Callback != "com."+legacybrand.Word+".instance:/connect" ||
		!InstanceProfile.OpaqueOwnerIDs {
		t.Fatal("instance profile constants drifted")
	}
	if _, err := CheckedProfile(DesktopProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckedProfile(InstanceProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckedProfile(nil); err == nil {
		t.Fatal("nil profile accepted")
	}
	tampered := *InstanceProfile
	tampered.TablePrefix = "injected;drop_"
	if _, err := CheckedProfile(&tampered); err == nil {
		t.Fatal("unreviewed profile accepted")
	}
	tamperedScope := *DesktopProfile
	tamperedScope.Scopes = []string{"admin"}
	if _, err := CheckedProfile(&tamperedScope); err == nil {
		t.Fatal("scope-tampered profile accepted")
	}
}

func TestUUIDHelpers(t *testing.T) {
	a, b := NewUUIDString(), NewUUIDString()
	if !CanonicalUUID(a) || !CanonicalUUID(b) || a == b {
		t.Fatalf("uuids %q %q", a, b)
	}
	if a[14] != '4' || !strings.Contains("89ab", string(a[19])) {
		t.Fatalf("not a v4 uuid: %q", a)
	}
	for _, bad := range []string{"", "not-a-uuid",
		"6D7B5F68-69D2-4D27-BB39-2D105A2143CA",
		"6d7b5f6869d24d27bb392d105a2143ca",
		"{6d7b5f68-69d2-4d27-bb39-2d105a2143ca}"} {
		if CanonicalUUID(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if !CanonicalUUID("6d7b5f68-69d2-4d27-bb39-2d105a2143ca") {
		t.Fatal("canonical uuid rejected")
	}
}
