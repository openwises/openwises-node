package storage

import (
	"sort"
	"strings"
)

// Central storage inventory (P3 storage step, GO-CUTOVER-GAP-20261104).
//
// The three central Go services (customer-identity, admin-identity,
// worker) open exactly two kinds of SQLite file in place:
//
//	accounts  <state>/accounts.db — one file per identity plane
//	          (customer state dir and admin state dir; identity_plane
//	          pins the plane). Portal accounts plus every package that
//	          shares the handle through Accounts.DB(): affiliate,
//	          directory, imcenter, hub, licensing authority/enrollment,
//	          identity instance store, cfprovider, adminpages, payment
//	          and operator read seams.
//	registry  <runtime root>/registry.db — connectivity onboarding
//	          registry (dedicated file, own connection).
//
// Agent-side files (heartbeat.sqlite, agent-telemetry.sqlite) and the
// platform/user-side stores (desktop_* identity profile, user_passkeys,
// operator local admission/inbox) are not central and stay SQLite.
//
// Every table is classified once here. The class decides the end
// state: Durable rows move to PostgreSQL (cmd/migrate-pg copies them,
// cmd/dbverify proves equality); Expirable rows belong in Valkey with a
// TTL and are NEVER copied — recovery must not resurrect old sessions,
// tickets, codes or counters (the decision's end-state rule).

// Database names one central SQLite file family.
type Database string

const (
	DBAccounts Database = "accounts"
	DBRegistry Database = "registry"
)

// Class is a table's end-state storage class.
type Class string

const (
	// ClassDurable: authoritative data; PostgreSQL in the end state.
	ClassDurable Class = "durable"
	// ClassExpirable: TTL-bounded data (sessions, rate limits,
	// throttles, one-time tokens, flow state); Valkey in the end
	// state; never migrated.
	ClassExpirable Class = "expirable"
	// ClassInternal: SQLite bookkeeping (sqlite_sequence); consumed
	// by migrate-pg to position identity sequences, not a table in PG.
	ClassInternal Class = "internal"
)

// TableSpec is one catalog entry.
type TableSpec struct {
	Name  string
	DB    Database
	Class Class
	// Owner is the Go package that creates or owns the table.
	Owner string
	// ValkeyPorted is true for expirable tables whose Go repository
	// already has a Valkey implementation selectable by flag.
	ValkeyPorted bool
	// Reserved: defined by a default-OFF line and absent from the
	// current production copy; migrated when present.
	Reserved bool
	// Sweep is the expiry predicate of a durable table that carries TTL
	// data (decision 2026-11-08: these stay in PostgreSQL, not Valkey).
	// The worker's sweeper deletes rows matching it with ? = now; it is
	// exactly the purge the owning code already runs, and every read
	// already treats such rows as absent, so a sweep is never visible.
	Sweep string
	Note  string
}

func durable(db Database, owner, note string, names ...string) []TableSpec {
	out := make([]TableSpec, 0, len(names))
	for _, n := range names {
		out = append(out, TableSpec{Name: n, DB: db, Class: ClassDurable, Owner: owner, Note: note})
	}
	return out
}

func reserved(owner string, names ...string) []TableSpec {
	out := durable(DBAccounts, owner, "default-OFF operator line; absent in production copy 2026-11-04", names...)
	for i := range out {
		out[i].Reserved = true
	}
	return out
}

// ttl is a durable table with expiring rows (kept in PostgreSQL with
// its expiry column and swept by the worker).
func ttl(owner, sweep, note string, names ...string) []TableSpec {
	out := durable(DBAccounts, owner, note+"; TTL rows in PG, worker sweep "+sweep, names...)
	for i := range out {
		out[i].Sweep = sweep
	}
	return out
}

// SweepTables lists the catalog tables with a sweep predicate.
func SweepTables(db Database) []TableSpec {
	var out []TableSpec
	for _, t := range CatalogTables(db) {
		if t.Sweep != "" {
			out = append(out, t)
		}
	}
	return out
}

func expirable(owner string, ported bool, note string, names ...string) []TableSpec {
	out := make([]TableSpec, 0, len(names))
	for _, n := range names {
		out = append(out, TableSpec{Name: n, DB: DBAccounts, Class: ClassExpirable, Owner: owner, ValkeyPorted: ported, Note: note})
	}
	return out
}

// CentralCatalog is the full central inventory. catalog_test.go keeps
// it closed over the source tree (every CREATE TABLE in a central
// package must be listed) and over the production-shaped fixture.
var CentralCatalog = func() []TableSpec {
	var c []TableSpec
	add := func(s []TableSpec) { c = append(c, s...) }
	// portal accounts core
	add(durable(DBAccounts, "portal", "", "accounts", "settings", "passkeys", "oauth_links",
		"auth_audit", "identity_plane", "profiles", "recovery_emails", "site_subscriptions",
		"stripe_subscriptions", "stripe_events"))
	add(expirable("portal", true, "opaque session digests; idle/absolute TTL", "sessions"))
	add(durable(DBAccounts, "portal", "remember-me token digests (60 days, sliding; expired rows swept on issue)", "remember_tokens"))
	add(durable(DBAccounts, "portal", "account role: 使用者 / 分享者 / both, active view (no row = not chosen yet)", "account_roles"))
	add(durable(DBAccounts, "portal", "account mails sent once each: welcome, sale, payout, statement (mail_key)", "account_mails"))
	add(durable(DBAccounts, "portal", "per-account feature overrides set by an administrator (pilot features)", "account_features"))
	add(durable(DBAccounts, "portal", "deleted accounts: id, masked e-mail, time, administrator, reason", "account_tombstones"))
	add(durable(DBAccounts, "portal", "-15u admin actions on an account with the reason, the pending 「全部结束后自动执行」 disable/delete and soft deletions (30-day restore window)",
		"account_admin_actions", "account_admin_schedules", "account_soft_deletions", "account_soft_deletion_emails"))
	add(durable(DBAccounts, "portal", "the buyer's own seat names (-15v; default = plan + letter)", "seat_display_names"))
	add(durable(DBAccounts, "portal", "Desktop connection performance samples (30 days, country only, no IP)", "desktop_perf"))
	add(durable(DBAccounts, "portal", "start of an unconfirmed Desktop SSH key registration per seat and key (shown as pending for 10 minutes; -15q)", "desktop_ssh_key_pending"))
	add(durable(DBAccounts, "portal", "accounts that switched Desktop diagnostics off (their reports are deleted)", "desktop_diag_optout"))
	add(durable(DBAccounts, "portal", "when each seat was last opened through the seat picker or the desktop app (seat picker order; deleted with the account)", "seat_last_entered"))
	add(durable(DBAccounts, "portal", "Desktop preferences, one JSON document per account (me/prefs, at most 4096 bytes; deleted with the account)", "desktop_prefs"))
	add(expirable("portal", true, "verification/reset/OAuth/passkey one-time tickets", "tickets"))
	add(expirable("portal", true, "login/register/forgot rate-limit attempts (24h window)", "attempts"))
	// directory
	add(durable(DBAccounts, "directory", "", "partner_sites", "directory_stats", "directory_signals",
		"seat_catalog", "instance_directory_links", "directory_promotions"))
	add(durable(DBAccounts, "directory", "time zone / locale each node last sent (provisional listing location; never from IP)", "node_locale_hints"))
	add(durable(DBAccounts, "nodeplace", "-18 node city id of the canonical list, 「测试节点」 flags and admin location hints (never from IP)", "node_locations", "node_test_flags", "node_location_hints"))
	add(durable(DBAccounts, "adminpages", "audited display-only promotion schedule revisions", "directory_promotion_audit"))
	// affiliate
	add(durable(DBAccounts, "affiliate", "", "affiliates", "affiliate_refs", "affiliate_clicks",
		"affiliate_commissions", "affiliate_payout_requests", "affiliate_settings", "affiliate_invites",
		"affiliate_first_payments", "affiliate_payout_submissions"))
	// payouts (issue #39 platform-collected payments; DDL applied with the portal core tables)
	add(durable(DBAccounts, "payouts", "sharer payout method + platform order settlement ledger", "sharer_payout_methods", "platform_orders", "platform_order_fees", "sharer_owed_entries"))
	// instance public seat plans (issue #8; DDL applied with the portal core tables; replaced per report)
	add(durable(DBAccounts, "instanceoffers", "latest public seat-plan snapshot and seat report per instance", "instance_public_offers", "instance_seat_reports"))
	// platform seat checkout orders (issue #39 phase B; DDL applied with the portal core tables)
	add(durable(DBAccounts, "seatcheckout", "platform-collected seat orders: checkout, subscriptions, paid invoices, deliveries to the instance",
		"seat_orders", "seat_subscriptions", "seat_invoices", "seat_invoice_payments", "seat_deliveries", "seat_manual", "seat_manual_log", "seat_refunds",
		"market_buyers", "seat_market", "instance_market", "seat_collection_pause"))
	add(durable(DBAccounts, "seatcheckout", "seats the node reported as ended or gone and when the centre ended them (node reconcile, 12-11)", "seat_node_reconcile"))
	// owner-managed node plans, usage rates and admin sign-in key (marketplace phase 2; DDL applied with the portal core tables)
	add(durable(DBAccounts, "nodeconfig", "sharer-managed seat plans and usage rates per node, sent to the node agent; reported cloud IDE route labels", "node_plans", "node_config", "node_ide_hosts", "node_suspensions", "node_deletions", "node_numbers", "node_sale_pause", "node_update_checks", "node_caps", "node_owner_labels", "node_seat_iso"))
	add(durable(DBAccounts, "nodeconfig", "relay legs: relay list and per-node relay settings (default_all, pilot, opt-out)", "relays", "relay_settings"))
	add(durable(DBAccounts, "nodeconfig", "per-seat workspace connection data and SSH host-key fingerprints reported by the node (OpenWises Desktop)", "node_seat_workspace", "node_ssh_host_keys"))
	add(durable(DBAccounts, "nodeconfig", "per-node workspace disk report and centre storage quota overrides per buyer ref (go-centre-94)", "node_ws_disk", "node_ws_quota"))
	// OpenWises Desktop sign-in (desktopapi; DDL applied with the portal core tables; code/token digests only)
	add(durable(DBAccounts, "desktopapi", "desktop sign-in grants, code/token digests (expires_at enforced in SQL) and audit", "desktop_auth_requests", "desktop_grants", "desktop_codes", "desktop_tokens", "desktop_audit"))
	// one-command node installer (owner 2026-11-11; single-use install codes, hashed)
	add(durable(DBAccounts, "nodeinstall", "single-use node install codes (sha256 only) and the instance each one claimed", "node_install_codes"))
	add(durable(DBAccounts, "nodeinstall", "one node per machine (-16): machine key per node, 接回原节点 offers and answers, reattach log, per-node automatic networking switch, -16b reminder ledger and notices", "node_host_machines", "node_install_reattach", "node_reattached", "node_auto_network", "node_reminders"))
	// node alerts (issue #31; DDL applied with the portal core tables; one row per instance each)
	add(durable(DBAccounts, "nodealerts", "attributable credential refusal counter + one-mail-per-outage record + network report refusal streaks (REPORTS alert) + end-to-end chain health (CHAIN alert)", "instance_auth_failures", "node_alert_mail", "instance_network_refusals", "node_alert_report_mail", "node_chain_health", "node_alert_chain_mail"))
	add(durable(DBAccounts, "nodealerts", "dead network job admin-mail record (NETWORK_DEAD alert: one mail per dead episode)", "node_alert_dead_mail"))
	add(durable(DBAccounts, "nodealerts", "seat isolation admin-mail record (SEAT_ISO alert: one mail per degraded episode)", "node_alert_seatiso_mail"))
	add(durable(DBAccounts, "nodealerts", "refused node transfer admin-mail record (TRANSFER_REFUSED alert: one mail per refusal)", "node_alert_xfer_mail"))
	// free benefit once per device (owner 2026-11-11; hashed device keys, 180-day purge)
	add(durable(DBAccounts, "apiaccess", "per-account grant for API calls from outside the workspace, set by the platform admin, with its audit", "account_api_access", "account_api_access_audit"))
	add(durable(DBAccounts, "freebenefit", "signup records, account device keys, free benefit holders and admin reviews (hashes only, purged after 180 days)", "signup_devices", "account_device_keys", "free_benefit_claims", "free_benefit_reviews"))
	// account bans (-14b; DDL applied with the portal core tables; identifiers as HMAC only)
	add(durable(DBAccounts, "bans", "account bans, ban worker state, hashed re-registration blocklist and its review queue", "account_bans", "ban_state", "ban_fingerprints", "ban_match_reviews"))
	add(durable(DBAccounts, "payouts", "payout freeze of banned sharers", "payout_freezes"))
	add(durable(DBAccounts, "payouts", "sharer 提现 PIN (bcrypt) and the append-only payout change history (-15p)", "sharer_payout_pins", "sharer_payout_history"))
	add(durable(DBAccounts, "payouts", "every saved payout method per sharer (提现方式 tabs; the one in use stays in sharer_payout_methods)", "sharer_payout_saved"))
	add(durable(DBAccounts, "payouts", "sharer-started payout requests (申请提现, one open per account; -15q)", "sharer_payout_requests"))
	// admin node transfer and bulk owner message (2026-11-27; no e-mail addresses stored)
	add(durable(DBAccounts, "portal", "admin node transfers (old/new owner, time, reason; decides who earns later seat payments)", "node_owner_transfers"))
	add(durable(DBAccounts, "portal", "admin bulk messages to node owners and their per-owner delivery state", "node_owner_messages", "node_owner_message_rcpts"))
	add(durable(DBAccounts, "portal", "old-owner mail confirmations of a node transfer (single use, 7 days; no token stored)", "node_transfer_confirms"))
	add(durable(DBAccounts, "nodeconfig", "owner rebind of a transferred node and its state (pending_rebind/acked/applied/done/failed/expired; no token stored)", "node_owner_rebinds"))
	// imcenter
	add(durable(DBAccounts, "imcenter", "", "im_threads", "im_messages"))
	add(durable(DBAccounts, "feedback", "private owned feedback, bounded opaque attachments and explicitly reviewed repository-publication outbox", "feedback_tickets", "feedback_attachments", "feedback_publications"))
	// hub
	add(durable(DBAccounts, "hub", "", "central_order_licenses", "central_license_facts",
		"instance_network_policy", "instance_network_consent_pending", "instance_network_queue", "instance_network_queue_audit", "instance_connector_delivery"))
	add(ttl("hub", "expires_at<=?", "authorization handoff envelope", "instance_authorization_handoffs"))
	// licensing
	add(durable(DBAccounts, "licensing", "", "license_authority_bindings", "instance_registrations"))
	add(ttl("licensing", "expires_at<=?", "one-shot enrollment request", "instance_enrollments"))
	// identity instance profile (TablePrefix instance_identity_)
	add(durable(DBAccounts, "identity", "", "instance_identity_site_policy", "instance_identity_devices",
		"instance_rotation_ops", "instance_rotation_results"))
	// Decision 2026-11-08 (coordinator): instance tokens stay durable so
	// a Valkey restart never forces every instance to re-authorize.
	add(durable(DBAccounts, "identity", "access/refresh token digests (expires_at enforced in SQL); kept durable by decision 2026-11-08", "instance_identity_tokens"))
	add(ttl("identity", "expires_at<=?", "PKCE authorization codes", "instance_identity_codes"))
	add(ttl("identity", "expires_at<?", "DPoP proof replay cache", "instance_identity_proofs"))
	add(ttl("identity", `"window"<?-3600`, "fixed-window rate-limit buckets", "instance_identity_rate_limits"))
	add(ttl("identity", "expires_at<?", "consent digests", "instance_identity_consents"))
	// cfprovider / adminpages / liveentry
	add(durable(DBAccounts, "cfprovider", "", "instance_cloudflare_resources"))
	add(durable(DBAccounts, "cfprovider", "manual backup table created 2026-11-04; copied verbatim, drop is a human decision", "instance_cloudflare_resources_bak_20261104"))
	add(durable(DBAccounts, "adminpages", "", "instance_binding_overrides", "runtime_alerts"))
	add(durable(DBAccounts, "liveentry", "Cloudflare token alert admin-mail record (issue #25: one mail per alert detail, 24 h reminder)", "cloudflare_alert_mail"))
	add(durable(DBAccounts, "liveentry", "Cloudflare token check no-verdict streak (check_failing alert after 3 passes)", "cloudflare_check_state"))
	add(durable(DBAccounts, "hub", "pilot grants (Python-era, read by hub)", "instance_pilot_grants"))
	add(durable(DBAccounts, "connectivity", "stale vestigial copy in accounts.db (registry lives in registry.db)", "onboarding"))
	// central payments (paymentsvc / software payment read seams)
	add(durable(DBAccounts, "paymentsvc", "", "central_payment_offers", "central_payment_orders",
		"central_payment_receipts", "central_payment_subscriptions", "central_payment_facts",
		"central_payment_deliveries", "central_payment_audit", "central_payment_reviews", "central_payment_refund_attempts"))
	// operator lines (default OFF; center-side tables)
	add(reserved("operator*", "operator_sale_orders", "operator_sale_checkouts", "operator_sale_receipts",
		"operator_cash_entries", "operator_cash_transactions", "operator_collection_observations",
		"operator_collection_reconciliations", "operator_entitlement_outbox", "operator_grant_deliveries",
		"operator_pricing_quotes", "operator_pricing_policies", "operator_pricing_cohorts",
		"operator_pricing_activations", "operator_pricing_audit", "operator_admissions",
		"operator_admission_events"))
	c = append(c, TableSpec{Name: "sqlite_sequence", DB: DBAccounts, Class: ClassInternal, Owner: "sqlite", Note: "AUTOINCREMENT high-water marks; positions PG identity sequences"})
	// registry.db
	c = append(c, TableSpec{Name: "onboarding", DB: DBRegistry, Class: ClassDurable, Owner: "connectivity"})
	c = append(c, TableSpec{Name: "sqlite_sequence", DB: DBRegistry, Class: ClassInternal, Owner: "sqlite"})
	return c
}()

// LookupTable returns the catalog entry for table in db.
func LookupTable(db Database, table string) (TableSpec, bool) {
	for _, t := range CentralCatalog {
		if t.DB == db && t.Name == table {
			return t, true
		}
	}
	return TableSpec{}, false
}

// CatalogTables lists the catalog entries of one database sorted by name.
func CatalogTables(db Database) []TableSpec {
	var out []TableSpec
	for _, t := range CentralCatalog {
		if t.DB == db {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ParseDatabase validates a --db value.
func ParseDatabase(v string) (Database, bool) {
	switch Database(strings.TrimSpace(v)) {
	case DBAccounts:
		return DBAccounts, true
	case DBRegistry:
		return DBRegistry, true
	}
	return "", false
}
