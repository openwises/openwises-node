package instanceweb

// User-visible product names in the account flows. Both are intentional
// divergences from the Python instance (which still says legacy-brand); the
// goldens apply them as declared overrides (golden_divergences_test.go).
const (
	// passkeys.options: generate_registration_options(rp_name=...). Only
	// the display name changes; the RP ID (site host) is unchanged, so
	// existing passkeys keep working.
	passkeyRPName = "OpenWises"
	// mailer._send_api: User-Agent sent to the Resend / mail API.
	mailUserAgent = "OpenWises-Mail/1.0"
)
