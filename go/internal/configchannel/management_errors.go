package configchannel

import (
	"errors"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/feedback"
)

var feedbackFailures = []struct {
	code string
	err  error
}{
	{"feedback_invalid", feedback.ErrInvalid},
	{"feedback_permission", feedback.ErrPermission},
	{"feedback_not_found", feedback.ErrNotFound},
	{"feedback_conflict", feedback.ErrConflict},
	{"feedback_quota", feedback.ErrQuota},
	{"feedback_unavailable", feedback.ErrUnavailable},
	{"feedback_uncertain", feedback.ErrUncertain},
}

// Only fixed, reviewed domain categories cross the channel. Exception text and
// its possible customer/provider values never become a wire field.
func managementFailureMessage(err error) (map[string]any, bool) {
	var promotionConflict *adminpages.DirectoryPromotionConflict
	if errors.As(err, &promotionConflict) {
		return map[string]any{"ok": false, "error": "promotion_changed"}, true
	}
	var promotionDenied *adminpages.DirectoryPromotionIneligible
	if errors.As(err, &promotionDenied) {
		return map[string]any{"ok": false, "error": "promotion_ineligible"}, true
	}
	var denied *adminpages.NodeQueueAuthorityRequired
	if errors.As(err, &denied) {
		return map[string]any{"ok": false, "error": "queue_authority_required"}, true
	}
	var busy *adminpages.TestAccountBusy
	if errors.As(err, &busy) {
		return map[string]any{"ok": false, "error": "test_account_busy"}, true
	}
	for _, failure := range feedbackFailures {
		if errors.Is(err, failure.err) {
			return map[string]any{"ok": false, "error": failure.code}, true
		}
	}
	if code := adminpages.SoftwarePaymentFailureCode(err); code != "" {
		return map[string]any{"ok": false, "error": "software_payment_failed", "code": code}, true
	}
	return nil, false
}

func decodeManagementFailure(operation string, response map[string]any) error {
	if len(response) == 2 && response["ok"] == false {
		if operation == "directory.promotions_save" {
			if response["error"] == "promotion_changed" {
				return &adminpages.DirectoryPromotionConflict{}
			}
			if response["error"] == "promotion_ineligible" {
				return &adminpages.DirectoryPromotionIneligible{}
			}
		}
		if operation == "nodes.queue_action" && response["error"] == "queue_authority_required" {
			return &adminpages.NodeQueueAuthorityRequired{}
		}
		if operation == "accounts.delete_test" && response["error"] == "test_account_busy" {
			return &adminpages.TestAccountBusy{}
		}
		if operation == "feedback.read" || operation == "feedback.action" {
			for _, failure := range feedbackFailures {
				if response["error"] == failure.code {
					return failure.err
				}
			}
		}
	}
	if (operation == "software_payments.read" || operation == "software_payments.action") && len(response) == 3 && response["ok"] == false && response["error"] == "software_payment_failed" {
		if code, ok := response["code"].(string); ok {
			err := &adminpages.SoftwarePaymentFailure{Code: code}
			if adminpages.SoftwarePaymentFailureCode(err) != "" {
				return err
			}
		}
	}
	return nil
}
