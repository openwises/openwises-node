// rotationresolve_connector_test.go: the 2026-11-09 Gia Lam freeze. The
// node froze mid-rotation; while the credential was locked the centre
// rotated the tunnel secret and cloudflared reported "Invalid tunnel
// secret". The refetch must not burn its cooldown while the credential
// is not usable, so the first health check after the rotation resolves
// fetches the current token over the authenticated channel and restarts
// the connector unit with no manual step.
package connectivity

import (
	"context"
	"testing"
)

func TestInvalidSecretWhileRotatingRefetchesOnceReady(t *testing.T) {
	rep, tr, _, health, runner, bundle, tokenPath, now, _ := incidentFixture(t)
	restarts := runner.restartCount()
	rotated := *bundle
	rotated.Token = rotationToken(t)
	tr.bundle = &rotated
	health.reading = HealthInvalidSecret
	// Credential rotating / being resolved: the fetch is refused locally.
	tr.fetchErr = errFetchNotReady
	rep.CheckHealth(context.Background())
	*now += HealthCheckSeconds
	tr.fetchErr = errFetchAccessExpired
	rep.CheckHealth(context.Background())
	if tr.fetches != 2 || runner.restartCount() != restarts || readToken(t, tokenPath) == rotated.Token {
		t.Fatalf("while not ready: fetches=%d restarts=%d", tr.fetches, runner.restartCount()-restarts)
	}
	// The rotation resolved; the very next check (well inside the 300 s
	// cooldown) fetches the current token and restarts the unit.
	tr.fetchErr = nil
	*now += HealthCheckSeconds
	rep.CheckHealth(context.Background())
	if tr.fetches != 3 || readToken(t, tokenPath) != rotated.Token || runner.restartCount() != restarts+1 ||
		rep.State != "connector_restarted" {
		t.Fatalf("after ready: fetches=%d restarts=%d state=%q", tr.fetches, runner.restartCount()-restarts, rep.State)
	}
	// A real fetch spends the cooldown as before.
	health.reading = HealthInvalidSecret
	*now += HealthCheckSeconds
	rep.CheckHealth(context.Background())
	if tr.fetches != 3 {
		t.Fatalf("cooldown not applied after a real fetch: %d", tr.fetches)
	}
}

func TestIsCredentialNotReady(t *testing.T) {
	if !IsCredentialNotReady(errFetchNotReady) || !IsCredentialNotReady(errFetchAccessExpired) ||
		IsCredentialNotReady(ErrCredentials) || IsCredentialNotReady(&StatusError{Status: 401, Code: "invalid_token"}) {
		t.Fatal("classification")
	}
}
