package main

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconnectivity"
)

// connect (one-command node installer): plan mode stays side-effect
// free; with --apply it prints the owner confirmation link of the
// pending request first, then the fixed error object when the
// confirmation cannot be completed. No code or token is printed.
func TestConnectPrintsLinkThenFixedError(t *testing.T) {
	if _, err := parseArgs([]string{"connect", "--config", "c", "--state-dir", "s"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := writeTestConfig(t, dir, nil)
	state := makeStateDir(t)
	var plan bytes.Buffer
	if code := runMain([]string{"connect", "--config", config, "--state-dir", state}, nil, &plan, &bytes.Buffer{}, runDeps{roundTripper: &recordRT{}}); code != 0 ||
		plan.String() != "{\"state\":\"plan\",\"command\":\"connect\",\"services_started\":false}\n" {
		t.Fatalf("plan: %d %q", code, plan.String())
	}
	const rid = "00000000-0000-4000-8000-000000000001"
	seedCreds(t, state, func(rec *connectivity.Record) {
		rec.Set("phase", "pending")
		rec.Set("request_id", rid)
		rec.Set("state", "state-connect-1")
	})
	rt := &recordRT{handler: func(*http.Request) (*http.Response, error) {
		return jsonResp(400, `{"error":"invalid_request"}`), nil
	}}
	var out bytes.Buffer
	code := runMain([]string{"connect", "--config", config, "--state-dir", state, "--apply"}, nil, &out, &bytes.Buffer{}, runDeps{roundTripper: rt})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := `{"state":"owner_confirmation_required","verification_uri":"` + testOrigin + `/instances/v1/onboarding/authorize?request_id=` + rid + `"}`
	if code != 1 || len(lines) != 2 || lines[0] != want ||
		lines[1] != `{"error":"owner_confirmation_or_registration_required","credentials_logged":false}` {
		t.Fatalf("connect: %d %q", code, out.String())
	}
	if strings.Contains(out.String(), "state-connect-1") {
		t.Fatal("pending state printed")
	}
}
