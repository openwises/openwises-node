package configchannel

import (
	"context"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/adminpages"
)

// DispatchAccounts is the customer accounts surface the channel
// serves: the settings read/write seam. *portal.Accounts
// satisfies it.
type DispatchAccounts interface {
	PlaneName() string
	PublicSettings() (map[string]any, error)
	SaveSettingsAs(actor string, form map[string]any) error
}

// AdminMailOperation relays an administrator mail (kind reset/stepup).
const AdminMailOperation = "mail.admin_send"

// AdminMailSender is the optional customer-accounts side of
// AdminMailOperation; *portal.Accounts satisfies it.
type AdminMailSender interface {
	SendAdminPlaneMail(kind, to, value string) error
	MailerMissing(err error) bool
}

// supportManager is the imcenter SupportManagement shape the
// business reader carries in its SupportManagement slot.
type supportManager interface {
	Perform(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error)
}

// OperatorPort is the optional typed port for the two operator
// control operations. configchannel never imports their owner; an
// implementation must report, by object identity, whether it serves
// exactly this channel's customer accounts.
type OperatorPort interface {
	ServesAccounts(accounts DispatchAccounts) bool
	OperatorReadPublic(ctx context.Context) (map[string]any, error)
	OperatorDisableCollection(ctx context.Context, expectedConfigVersion, auditActor string) (map[string]any, error)
}

const (
	operatorReadPublic        = "operator.read_public"
	operatorDisableCollection = "operator.disable_collection"
)

var operatorResultFields = map[string]bool{
	"source_state": true, "version": true, "enabled": true,
	"operator_collection_enabled": true, "changed": true,
}

// Dispatch ports configuration_channel.dispatch: the allowlisted
// operation router on the service side. businessAccounts is the
// very accounts port the business reader was constructed over —
// Python's `business.a is accounts` identity check. It carries no
// operator port, so operator.* stay unsupported exactly as before.
func Dispatch(ctx context.Context, accounts DispatchAccounts, business *adminpages.BusinessReader, businessAccounts adminpages.AccountsPort, request map[string]any) (map[string]any, error) {
	return DispatchWithOperator(ctx, accounts, business, businessAccounts, nil, request)
}

// DispatchWithOperator is Dispatch plus an explicit optional operator
// port. With a nil port, or a port that does not serve accounts, the
// two operator operations are refused as unsupported.
func DispatchWithOperator(ctx context.Context, accounts DispatchAccounts, business *adminpages.BusinessReader, businessAccounts adminpages.AccountsPort, operator OperatorPort, request map[string]any) (map[string]any, error) {
	if accounts.PlaneName() != "customer" {
		return nil, permissionErr("Customer configuration service required")
	}
	operationRaw, hasOp := request["operation"]
	payloadRaw, hasPayload := request["payload"]
	actorRaw, hasActor := request["actor"]
	if len(request) != 3 || !hasOp || !hasPayload || !hasActor {
		return nil, valueErr("Invalid request")
	}
	actor, ok := actorRaw.(string)
	if !ok || actor == "" || utf8.RuneCountInString(actor) > 128 || strings.ContainsAny(actor, "\r\n\x00") {
		return nil, valueErr("Invalid actor")
	}
	payload, ok := payloadRaw.(map[string]any)
	if !ok {
		return nil, valueErr("Invalid payload")
	}
	operation, _ := operationRaw.(string)
	shared := business != nil && business.UsesAccounts(businessAccounts)
	switch operation {
	case "referrals.read":
		if !shared {
			return nil, valueErr("Referral reader unavailable")
		}
		result, err := business.Referral.Read(ctx, payload)
		if err != nil {
			return nil, err
		}
		return adminpages.ReferralResultToMap(result), nil
	case "referrals.manage_read", "referrals.manage_action":
		if !shared || business.ReferralManagement == nil {
			return nil, valueErr("Referral manager unavailable")
		}
		return business.ReferralManagement.Perform(ctx, strings.TrimPrefix(operation, "referrals."), payload, actor)
	case "support.list", "support.thread", "support.send", "support.read":
		if !shared {
			return nil, valueErr("Support manager unavailable")
		}
		manager, ok := business.SupportManagement.(supportManager)
		if !ok || manager == nil {
			return nil, valueErr("Support manager unavailable")
		}
		return manager.Perform(ctx, strings.TrimPrefix(operation, "support."), payload, actor)
	case "bindings.approve", "bindings.clear", "bindings.revoke":
		if !shared || business.Bindings == nil {
			return nil, valueErr("Binding manager unavailable")
		}
		return business.Bindings.Perform(ctx, strings.TrimPrefix(operation, "bindings."), payload, actor)
	case "directory.list":
		if !shared || business.DirectoryMgmt == nil {
			return nil, valueErr("Directory manager unavailable")
		}
		page, err := business.DirectoryMgmt.List(ctx, payload)
		if err != nil {
			return nil, err
		}
		return adminpages.DirectoryPageToMap(page), nil
	case "directory.promotions_list", "directory.promotions_save":
		if !shared || business.Promotions == nil || !business.Promotions.ServesAccounts(businessAccounts) {
			return nil, valueErr("Directory promotion manager unavailable")
		}
		op := "list"
		if operation == "directory.promotions_save" {
			op = "save"
		}
		return business.Promotions.Perform(ctx, op, payload, actor)
	case "nodes.manage_list":
		if !shared || business.NodeManagement == nil || !business.NodeManagement.UsesAccounts(businessAccounts) {
			return nil, valueErr("Node manager unavailable")
		}
		page, err := business.NodeManagement.Read(ctx, payload)
		if err != nil {
			return nil, err
		}
		return adminpages.NodeManagementResultToMap(page), nil
	case "nodes.queue_list", "nodes.queue_action":
		if !shared || business.NodeQueue == nil || !business.NodeQueue.ServesAccounts(businessAccounts) {
			return nil, valueErr("Node task manager unavailable")
		}
		op := "list"
		if operation == "nodes.queue_action" {
			op = "action"
		}
		return business.NodeQueue.Perform(ctx, op, payload, actor)
	case "desktopdl.installs":
		if !shared {
			return nil, valueErr("Desktop installs unavailable")
		}
		return adminpages.DesktopInstallsPerform(businessAccounts.DB(), businessAccounts.Now())
	case "desktopdl.read", "desktopdl.baseline":
		if !shared {
			return nil, valueErr("Desktop downloads unavailable")
		}
		return adminpages.DesktopDLPerform(businessAccounts.DB(), businessAccounts.Now(), strings.TrimPrefix(operation, "desktopdl."), payload, actor)
	case "manualseats.list", "manualseats.lookup", "manualseats.nodes", "manualseats.plans", "manualseats.grant", "manualseats.extend", "manualseats.revoke", "manualseats.share_grant", "manualseats.move", "manualseats.plan_delete", "manualseats.set_pct", "manualseats.plan_gate", "manualseats.set_usd", "manualseats.capacity_pin", "manualseats.capacity", "manualseats.pins":
		if !shared || business.ManualSeats == nil || !business.ManualSeats.UsesAccountsDB(businessAccounts.DB()) {
			return nil, valueErr("Manual seats unavailable")
		}
		return business.ManualSeats.Perform(managementContext(ctx, actor), strings.TrimPrefix(operation, "manualseats."), payload, actor)
	case "relays.list", "relays.save", "relays.settings", "relays.pubkey",
		"relays.detail", "relays.create", "relays.edit", "relays.state", "relays.secret", "relays.code", "relays.stats",
		"relays.drain", "relays.job", "relays.probe", "relays.delete", "relays.override", "relays.find", "relays.impact":
		if !shared || business.Relays == nil || !business.Relays.UsesAccountsDB(businessAccounts.DB()) {
			return nil, valueErr("Relay manager unavailable")
		}
		return business.Relays.Perform(managementContext(ctx, actor), operation, payload, actor)
	case "software_payments.read", "software_payments.action":
		if !shared || business.SoftwarePayments == nil || !business.SoftwarePayments.ServesAccounts(businessAccounts) {
			return nil, valueErr("Software payment manager unavailable")
		}
		return business.SoftwarePayments.Perform(managementContext(ctx, actor), strings.TrimPrefix(operation, "software_payments."), payload, actor)
	case "feedback.read", "feedback.action":
		if !shared || business.Feedback == nil || !business.Feedback.UsesAccountsDB(businessAccounts.DB()) {
			return nil, valueErr("Feedback manager unavailable")
		}
		return business.Feedback.Perform(managementContext(ctx, actor), strings.TrimPrefix(operation, "feedback."), payload, actor)
	case "directory.save":
		if !shared || business.DirectoryMgmt == nil {
			return nil, valueErr("Directory manager unavailable")
		}
		// The service side renders conflict text in the process
		// default language, as Python's server-side language
		// context does.
		return business.DirectoryMgmt.Save(ctx, payload, actor, "zh")
	case "payouts.list", "payouts.count", "payouts.mark_paid", "payouts.queue", "payouts.mark_paid_many",
		"payouts.seats", "payouts.retry_action", "payouts.set_fee", "payouts.resolve_partial",
		"payouts.refund_quote", "payouts.refund_deducted", "payouts.fee_rate", "payouts.set_fee_rate", "payouts.pin_reset", "payouts.cancel_request":
		if !shared || business.Payouts == nil {
			return nil, valueErr("Payout ledger unavailable")
		}
		return business.Payouts.Perform(ctx, strings.TrimPrefix(operation, "payouts."), payload, actor)
	case "payram.get", "payram.save", "payram.clear", "payram.test", "payram.enable", "payram.set_fee":
		if !shared || business.PayRam == nil {
			return nil, valueErr("PayRam settings unavailable")
		}
		return business.PayRam.Perform(ctx, strings.TrimPrefix(operation, "payram."), payload, actor)
	case "nodealerts.list", "nodealerts.count", "nodealerts.chain":
		if !shared || business.NodeAlerts == nil {
			return nil, valueErr("Node alerts unavailable")
		}
		return business.NodeAlerts.Perform(strings.TrimPrefix(operation, "nodealerts."), payload)
	case "nodealerts.ack":
		// c92: the administrator hides one alert episode (audited).
		w, ok := business.NodeAlerts.(interface {
			PerformAs(string, map[string]any, string) (map[string]any, error)
		})
		if !shared || business.NodeAlerts == nil || !ok {
			return nil, valueErr("Node alerts unavailable")
		}
		return w.PerformAs("ack", payload, actor)
	case "runtimealerts.list":
		// Issue #25: persisted runtime alerts for /admin/node-alerts.
		if !shared || len(payload) != 0 {
			return nil, valueErr("Runtime alerts unavailable")
		}
		return adminpages.RuntimeAlertsToMap(business.RuntimeAlerts()), nil
	case "apiaccess.search", "apiaccess.set":
		if !shared || business.APIAccess == nil {
			return nil, valueErr("API access unavailable")
		}
		return business.APIAccess.Perform(strings.TrimPrefix(operation, "apiaccess."), payload, actor)
	case "nodeadmin.clear_location", "nodeadmin.set_test", "nodeadmin.location_report":
		// -18 node location rules (liveentry/node_place.go).
		if !shared || business.NodeAdmin == nil {
			return nil, valueErr("Node manager unavailable")
		}
		return business.NodeAdmin.Perform(ctx, strings.TrimPrefix(operation, "nodeadmin."), payload, actor)
	case "nodeadmin.detail", "nodeadmin.set_listed", "nodeadmin.move_hostname", "nodeadmin.suspend", "nodeadmin.resume", "nodeadmin.retire_hostname", "nodeadmin.deregister", "nodeadmin.rotate_sso", "nodeadmin.list", "nodeadmin.dashboard", "nodeadmin.cleanup_candidates", "nodeadmin.page", "nodeadmin.tab", "nodeadmin.check_update", "nodeadmin.release_hold", "nodeadmin.seat_override", "nodeadmin.ws_quota", "nodeadmin.renew_license", "nodeadmin.node_policy", "nodeadmin.seat_issues", "nodeadmin.full", "nodeadmin.set_label", "nodeadmin.set_location", "nodeadmin.pause_sales", "nodeadmin.resume_sales", "nodeadmin.plan_draft", "nodeadmin.plan_draft_publish", "nodeadmin.plan_draft_discard", "nodeadmin.plan_list", "nodeadmin.plan_save", "nodeadmin.plan_archive":
		if !shared || business.NodeAdmin == nil {
			return nil, valueErr("Node manager unavailable")
		}
		return business.NodeAdmin.Perform(ctx, strings.TrimPrefix(operation, "nodeadmin."), payload, actor)
	case "nodeadmin.transfer_preview", "nodeadmin.transfer", "nodeadmin.owner_message_preview", "nodeadmin.owner_message",
		"nodeadmin.transfer_setting", "nodeadmin.transfer_setting_save", "nodeadmin.transfer_ask":
		// Admin node transfer and bulk 「给节点主人发消息」 (liveentry/node_transfer.go).
		if !shared || business.NodeAdmin == nil {
			return nil, valueErr("Node manager unavailable")
		}
		return business.NodeAdmin.Perform(ctx, strings.TrimPrefix(operation, "nodeadmin."), payload, actor)
	case "seatadmin.list", "seatadmin.cancel", "seatadmin.end_now", "seatadmin.archive", "seatadmin.reassign", "seatadmin.move":
		if !shared || business.SeatAdmin == nil {
			return nil, valueErr("Seat manager unavailable")
		}
		return business.SeatAdmin.Perform(ctx, strings.TrimPrefix(operation, "seatadmin."), payload, actor)
	case "accounts.list", "accounts.set_status", "accounts.set_feature", "accounts.delete", "accounts.detail", "accounts.set_roles", "accounts.send_reset", "accounts.search", "accounts.profile", "accounts.end_sessions", "accounts.resend_verify", "accounts.audit", "accounts.inbox",
		"accounts.inflight", "accounts.guarded", "accounts.schedule", "accounts.schedule_cancel", "accounts.action_log", "accounts.zero_ban", "accounts.finance_report", "accounts.view_as",
		"accounts.ban_view", "accounts.ban_buyer", "accounts.ban_sharer", "accounts.ban_list", "accounts.ban_reviews", "accounts.ban_review_decide",
		"accounts.create_test", "accounts.delete_test", "accounts.set_email":
		if !shared || business.AccountAdmin == nil || !business.AccountAdmin.ServesCustomerAccounts(businessAccounts) {
			return nil, valueErr("Account manager unavailable")
		}
		return business.AccountAdmin.PerformAccountAdmin(ctx, strings.TrimPrefix(operation, "accounts."), payload, actor)
	case "network.placeholders", "network.placeholder_save", "network.placeholder_delete":
		if !shared || business.AccountAdmin == nil || !business.AccountAdmin.ServesCustomerAccounts(businessAccounts) {
			return nil, valueErr("Network manager unavailable")
		}
		return business.AccountAdmin.PerformNetworkAdmin(ctx, strings.TrimPrefix(operation, "network."), payload, actor)
	case "freebenefit.list", "freebenefit.count", "freebenefit.decide":
		if !shared || business.FreeReview == nil {
			return nil, valueErr("Free benefit review unavailable")
		}
		return business.FreeReview.Perform(strings.TrimPrefix(operation, "freebenefit."), payload, actor)
	case "business.read":
		if !shared {
			return nil, valueErr("Business reader unavailable")
		}
		result, err := business.Read(ctx, payload)
		if err != nil {
			return nil, err
		}
		return adminpages.BusinessResultToMap(result), nil
	case AdminMailOperation:
		// -15r: the admin plane has no mail settings of its own; it sends
		// its reset link / step-up code with the customer sender. Fixed
		// templates only (the customer side checks the value's shape).
		sender, ok := accounts.(AdminMailSender)
		kind, k1 := payload["kind"].(string)
		to, k2 := payload["to"].(string)
		value, k3 := payload["value"].(string)
		if !ok || len(payload) != 3 || !k1 || !k2 || !k3 || len(to) > 254 || len(value) > 256 {
			return nil, valueErr("Invalid mail request")
		}
		if err := sender.SendAdminPlaneMail(kind, to, value); err != nil {
			if sender.MailerMissing(err) {
				return map[string]any{"sent": false}, nil
			}
			return nil, valueErr("Mail not sent")
		}
		return map[string]any{"sent": true}, nil
	case "auth.read_public":
		if len(payload) != 0 {
			return nil, valueErr("Read payload must be empty")
		}
		result, err := accounts.PublicSettings()
		if err != nil {
			return nil, err
		}
		for k := range result {
			if !adminpages.PublicFieldSet[k] {
				return nil, runtimeErr("Unexpected configuration field")
			}
		}
		return result, nil
	case "auth.save":
		for k := range payload {
			if !adminpages.WriteFieldSet[k] {
				return nil, valueErr("Unsupported configuration field")
			}
		}
		for _, v := range payload {
			switch v.(type) {
			case string, bool:
			default:
				return nil, valueErr("Invalid value")
			}
		}
		if err := accounts.SaveSettingsAs("admin-plane:"+actor, payload); err != nil {
			return nil, markAuthSave(err)
		}
		return map[string]any{"saved": true}, nil
	case operatorReadPublic, operatorDisableCollection:
		if operator == nil || !operator.ServesAccounts(accounts) {
			return nil, valueErr("Unsupported operation")
		}
		var result map[string]any
		var err error
		if operation == operatorReadPublic {
			if len(payload) != 0 {
				return nil, valueErr("Read payload must be empty")
			}
			result, err = operator.OperatorReadPublic(ctx)
		} else {
			version, ok := payload["expected_config_version"].(string)
			if len(payload) != 1 || !ok {
				return nil, valueErr("Invalid operator payload")
			}
			result, err = operator.OperatorDisableCollection(ctx, version, "admin-plane:"+actor)
		}
		if err != nil {
			return nil, err
		}
		for k := range result {
			if !operatorResultFields[k] {
				return nil, runtimeErr("Unexpected operator field")
			}
		}
		return result, nil
	}
	return nil, valueErr("Unsupported operation")
}

// authSaveRejection is the package-private auth.save marker: built
// only inside the auth.save case, after the request shape, actor,
// field and type checks, and only around a source carrier with a
// known code. The server publishes its code for auth.save alone;
// other operations returning the same carrier are never marked.
// Error is the fixed local text of the code; Unwrap keeps the source
// chain for direct Dispatch callers (errors.Is ErrValue / As carrier)
// exactly as before.
type authSaveRejection struct {
	code adminpages.AuthSettingsCode
	err  error
}

func (r *authSaveRejection) Error() string {
	return adminpages.NewAuthSettingsValidationError(r.code).Error()
}
func (r *authSaveRejection) Unwrap() error { return r.err }

func markAuthSave(err error) error {
	carrier, ok := adminpages.AuthSettingsValidation(err)
	if !ok {
		return err
	}
	code, _ := carrier.Code()
	return &authSaveRejection{code: code, err: err}
}
