package instanceweb

// Legacy names the users-and-lifecycle area shares with the Python
// instance. They stay byte-identical until a coordinated cutover; every
// occurrence in usr_* Go code goes through these constants.
const (
	// guide.mail_text / guide.provision_message: the product word in the
	// English welcome mail and the copy-paste provisioning message.
	// Intentional divergence from Python (legacy-brand); see
	// golden_divergences_test.go.
	usrProductWord = "OpenWises"
	// kv key prefix payments.pause_renewals remembers paused renewals under.
	usrPausedKVPrefix = "pay_paused_"
	// gateway.new_secret value prefix (the gateway refuses values with its
	// own prefix; restores need the value made here).
	usrSecretPrefix = "sk-apl-"
)
