package hub

import (
	"errors"
	"fmt"
	"testing"
)

// 2026-11-11: only authenticated submissions feed the REPORTS node
// alert; a refusal carries its fixed code, success clears it.
func TestReportsObserveSubmit(t *testing.T) {
	var refused, accepted []string
	r := &NetworkReports{
		OnRefused:  func(iid, code string) { refused = append(refused, iid+":"+code) },
		OnAccepted: func(iid string) { accepted = append(accepted, iid) },
	}
	r.observeSubmit("i1", true, pairing("network_consent_required", 403))
	r.observeSubmit("i1", true, fmt.Errorf("wrapped: %w", pairing("report_replay", 409)))
	r.observeSubmit("i1", false, pairing("network_consent_required", 403)) // unauthenticated
	r.observeSubmit("i1", true, errors.New("database is locked"))          // not a refusal
	r.observeSubmit("i1", false, nil)
	r.observeSubmit("i1", true, nil)
	if fmt.Sprint(refused) != "[i1:network_consent_required i1:report_replay]" || fmt.Sprint(accepted) != "[i1]" {
		t.Fatalf("refused=%v accepted=%v", refused, accepted)
	}
	(&NetworkReports{}).observeSubmit("i1", true, pairing("x", 403)) // nil hooks are fine
}
