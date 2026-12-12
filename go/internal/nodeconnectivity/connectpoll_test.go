package connectivity

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPollUntilConnectedRetriesTransient(t *testing.T) {
	seq := []error{ErrTransportFailed, &StatusError{Status: 502}, &AmbiguousError{Op: "request", Err: errors.New("timeout")}, &StatusError{Status: 429}, nil}
	n := 0
	poll := func(context.Context) (string, error) {
		err := seq[n]
		n++
		if err == nil {
			return "connected", nil
		}
		return "", err
	}
	var out bytes.Buffer
	if rc := pollUntilConnected(context.Background(), poll, &out, time.Millisecond); rc != 0 || n != len(seq) {
		t.Fatalf("rc %d after %d polls: %s", rc, n, out.String())
	}
	if !strings.Contains(out.String(), `"state":"connected"`) {
		t.Fatalf("out %s", out.String())
	}
}

func TestPollUntilConnectedStopsOnDefinitive(t *testing.T) {
	for _, def := range []error{&StatusError{Status: 403, Code: "access_denied"}, &StatusError{Status: 400}, ErrStaleCredentialWrite} {
		n := 0
		poll := func(context.Context) (string, error) { n++; return "", def }
		var out bytes.Buffer
		if rc := pollUntilConnected(context.Background(), poll, &out, time.Millisecond); rc != 1 || n != 1 {
			t.Fatalf("%v: rc %d after %d polls", def, rc, n)
		}
		if !strings.Contains(out.String(), "owner_confirmation_or_registration_required") {
			t.Fatalf("out %s", out.String())
		}
	}
}

func TestPollUntilConnectedTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	poll := func(context.Context) (string, error) { return "pending", nil }
	var out bytes.Buffer
	if rc := pollUntilConnected(ctx, poll, &out, time.Millisecond); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
	// transient errors to the end: still a timeout, never a hang
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if rc := pollUntilConnected(ctx2, func(context.Context) (string, error) { return "", ErrTransportFailed }, &out, time.Millisecond); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
}
