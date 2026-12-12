// Package legacybrand is the single place that knows the retired product
// word. Owner rule: the word must appear nowhere in the code base, so it is
// assembled from two parts here and every pre-rename wire, cookie, unit,
// file, label or extension name that the node still has to read is
// derived from it below.
//
// Phase A (node release that ships this package): the node reads both the
// old and the new names everywhere and writes only the new ones.
// Phase B (centre): the centre issues only new names and still accepts
// the old ones.
// Phase C (next node release, after every live node runs phase A): this
// package is deleted; the compiler then lists every compat path to drop.
//
// scripts/check_brandword.py keeps the node scope at zero literal
// occurrences and allows the split spelling only in this directory.
package legacybrand

import (
	"bytes"
	"os"
)

const (
	// Word is the retired word, lower case.
	Word = "wises" + "pi"
	// Title is its mixed-case product spelling.
	Title = "Wises" + "Pi"
	// Upper is its upper-case spelling (environment names).
	Upper = "WISES" + "PI"
	// Capital is its capitalised spelling (one header name).
	Capital = "Wises" + "pi"
)

// OAuth clients of the desktop and instance-agent profiles. Stored rows
// still carry these client ids (profile ClientID); requests may use them
// or the renamed openwises pair.
const (
	DesktopClientID  = Word + "-desktop"
	DesktopCallback  = "com." + Word + ".desktop:/connect"
	InstanceClientID = Word + "-instance-agent"
	InstanceCallback = "com." + Word + ".instance:/connect"
)

// Protocol labels and types the node still accepts.
const (
	// DPoPNonceLabel is the MAC domain of server nonces issued before the
	// rename (accepted while still inside their lifetime).
	DPoPNonceLabel = Word + ".desktop.dpop.nonce.v1"
	// ReceiptType and ReceiptAudience are the licence receipt pair the
	// centre issued before phase B.
	ReceiptType     = Word + "-license+jwt"
	ReceiptAudience = Word + "-instance-license-v1"
	// InstanceProofType, InstanceProofPath and VisitorHealthPath are the
	// retired proof names (no longer served; tests prove they stay off).
	InstanceProofType = Word + "-instance-proof+jwt"
	InstanceProofPath = "/.well-known/" + Word + "-instance"
	VisitorHealthPath = "/.well-known/" + Word + "/health"
)

// On-disk names written by older releases.
const (
	ConnectorUnitPrefix     = Word + "-connector-"
	WebOriginDropIn         = "91-" + Word + "-public-origin.conf"
	WebOriginManifestPrefix = Word + "-web-origin-"
	ConnectorDescription    = Title + " instance connector"
	// UnitPrefix is the unit name prefix web units carried before the rename.
	UnitPrefix = Word + "-"
	// IDERouteDomain is the HMAC domain of IDE route host labels (changing
	// it would move every existing IDE host name).
	IDERouteDomain = Word + "-ide-route-v1"
	// CodexMarkerPurpose is the binding purpose inside existing Codex
	// scoped-provider markers in seat homes.
	CodexMarkerPurpose = Word + "-codex-scoped-provider-v1"
	// GatewayCLIName is the gateway CLI file name on pre-installer hosts.
	GatewayCLIName = Word
	// GatewayContainerCmd was the PLATFORM_GATEWAY_CMD default before the
	// one-command installer (which always sets the variable).
	GatewayContainerCmd = "docker exec -i apl-gateway " + Word
	// RuntimeSettingsLock and RuntimeSettingsTempPrefix are the runtime
	// settings lock and temp names older releases left in seat homes.
	RuntimeSettingsLock       = "." + Word + "-runtime-settings.lock"
	RuntimeSettingsTempPrefix = "." + Word + "-settings-"
	// UpdateLockName is the update-clone lock older releases took.
	UpdateLockName = Word + "-update.lock"
)

// Stored settings, cookies and environment names.
const (
	MailProviderID       = Word + "-mail"
	MailProviderPrefix   = Word + "_mail"
	MailEnvPrefix        = "PLATFORM_" + Upper + "_MAIL_"
	DesktopPendingCookie = Word + "_desktop_pending"
	DesktopScheme        = Word
	DesktopProfileType   = Word + "-desktop"
)

// IDE extensions installed by older releases (uninstalled on sight).
const (
	IDEPublisher          = Title
	IDEStartupExtensionID = Title + ".claude-startup"
	IDELayoutExtensionID  = Title + ".ide-layout"
)

// Fixture placeholders. Test fixtures captured from the old reference
// implementation keep their exact bytes, with the word stored as one of
// these markers; ExpandFixture restores it before a test compares bytes.
var placeholders = []struct{ mark, word string }{
	{"@@LB@@", Word},
	{"@@LBT@@", Title},
	{"@@LBU@@", Upper},
	{"@@LBC@@", Capital},
}

// ExpandFixture returns raw with every placeholder replaced by the word in
// its original spelling.
func ExpandFixture(raw []byte) []byte {
	for _, p := range placeholders {
		raw = bytes.ReplaceAll(raw, []byte(p.mark), []byte(p.word))
	}
	return raw
}

// CollapseFixture is the inverse of ExpandFixture (used by the fixture
// rewrite tool and its round-trip test).
func CollapseFixture(raw []byte) []byte {
	for _, p := range placeholders {
		raw = bytes.ReplaceAll(raw, []byte(p.word), []byte(p.mark))
	}
	return raw
}

// ReadFixture is os.ReadFile followed by ExpandFixture (test fixtures).
func ReadFixture(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ExpandFixture(raw), nil
}
