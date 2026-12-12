package configchannel

import (
	"context"
	"errors"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/feedback"
)

func TestManagementCapabilityIsPrivateAndActorBound(t *testing.T) {
	ctx := context.Background()
	if AuthorizeManagementActor(ctx, "admin") == nil {
		t.Fatal("bare administrator identifier granted a capability")
	}
	if AuthorizeManagementActor(context.WithValue(ctx, "managementActorKey", "admin"), "admin") == nil {
		t.Fatal("request-like context string forged a capability")
	}
	bound := managementContext(ctx, "real-admin")
	if AuthorizeManagementActor(bound, "real-admin") != nil {
		t.Fatal("trusted invocation lost its actor")
	}
	if AuthorizeManagementActor(bound, "other-admin") == nil {
		t.Fatal("capability was reusable by another actor")
	}
	canceled, cancel := context.WithCancel(bound)
	cancel()
	if AuthorizeManagementActor(canceled, "real-admin") == nil {
		t.Fatal("canceled management invocation was accepted")
	}
}

func TestManagementDomainErrorsAreExactAndOperationBound(t *testing.T) {
	cases := []struct {
		operation string
		err       error
	}{
		{"nodes.queue_action", &adminpages.NodeQueueAuthorityRequired{}},
		{"directory.promotions_save", &adminpages.DirectoryPromotionConflict{}},
		{"directory.promotions_save", &adminpages.DirectoryPromotionIneligible{}},
		{"software_payments.action", &adminpages.SoftwarePaymentFailure{Code: "conflict"}},
		{"software_payments.read", &adminpages.SoftwarePaymentFailure{Code: "unavailable"}},
		{"feedback.action", feedback.ErrConflict}, {"feedback.read", feedback.ErrNotFound},
		{"feedback.action", feedback.ErrQuota}, {"feedback.action", feedback.ErrUncertain},
	}
	for _, tc := range cases {
		response, ok := managementFailureMessage(tc.err)
		if !ok {
			t.Fatal("typed business failure lost wire category")
		}
		decoded := decodeManagementFailure(tc.operation, response)
		if decoded == nil {
			t.Fatalf("fixed error not decoded for %s", tc.operation)
		}
		if tc.operation == "feedback.action" || tc.operation == "feedback.read" {
			if !errors.Is(decoded, tc.err) {
				t.Fatal("feedback error identity lost")
			}
		}
		if decodeManagementFailure("auth.save", response) != nil {
			t.Fatal("domain error was accepted for an unrelated operation")
		}
		response["detail"] = "must never cross the channel"
		if decodeManagementFailure(tc.operation, response) != nil {
			t.Fatal("extra fields were accepted as a typed domain failure")
		}
	}
	if _, ok := managementFailureMessage(errors.New("private provider or database diagnostic")); ok {
		t.Fatal("raw exception was turned into public domain data")
	}
	if _, ok := managementFailureMessage(&adminpages.SoftwarePaymentFailure{Code: "unreviewed_provider_detail"}); ok {
		t.Fatal("unknown payment error code was published")
	}
}
