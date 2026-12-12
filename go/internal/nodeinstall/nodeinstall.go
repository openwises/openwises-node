// Package nodeinstall is the centre side of the one-command node
// installer (owner 2026-11-11, sharer phase 2: "as simple as
// possible"). The user centre shows one button, 「生成安装命令 /
// Create install command」; it mints a single-use install code for the
// signed-in owner and shows one copy-paste command:
//
//	curl -fsSLo ow-node.sh https://<centre>/install/node.sh && \
//	  echo "<sha256>  ow-node.sh" | sha256sum -c - && sudo bash ow-node.sh <code>
//
// node.sh (deploy/node/install-node.sh, built per release by
// scripts/build_node_release.py) carries the sha256 of every bundle it
// may download, so the chain is: centre page (https) -> node.sh hash
// -> bundle hash. The installer generates the instance id, then trades
// the code for its agent configuration at
//
//	POST /instance/v1/install-config {"code":"owi_<32 hex>","instance_id":"<uuid>"}
//
// which claims the instance for the code's owner under the existing
// license rules (hub.Claims.ClaimForOwner: active delivered license,
// capacity, occupancy) and returns the pinned agent config (origin,
// site id, binding, receipt verification key, node zone). The code is
// used up by the first exchange, valid CodeTTL seconds, and stored only
// as its SHA-256. The owner still confirms the node in the browser (the
// agent's begin prints the authorize link), exactly as before: the code
// replaces typing order/instance ids, never the owner confirmation.
//
// Release files are served from ReleaseDir under /install/ (node.sh,
// SHA256SUMS, latest.json, the bundles); nothing is served when the
// directory is unset, and the user centre then keeps its old text.
package nodeinstall

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"openwises/platform/internal/licensing"
)

// ExchangePath is the code exchange endpoint (instance channel prefix,
// no DPoP: the installer has no credentials yet).
const ExchangePath = "/instance/v1/install-config"

// AssetPrefix is where the release files are served.
const AssetPrefix = "/install/"

// InstallerName is the installer script file name.
const InstallerName = "node.sh"

// CodeTTL is the lifetime of an install code (seconds).
const CodeTTL = 3600

// Schema is the additive DDL (applied by Initialize).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS node_install_codes(code_hash TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,
    created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER,instance_id TEXT)`,
	`CREATE INDEX IF NOT EXISTS node_install_codes_expires ON node_install_codes(expires)`,
}

// Error is a refusal with an owner-facing code.
type Error struct{ Code string }

func (e *Error) Error() string { return "nodeinstall: " + e.Code }

var (
	// ErrNoLicense: the owner has no active license (no fee tier
	// chosen, nothing bought).
	ErrNoLicense = &Error{"no_license"}
	// ErrSlotsFull: every active license of the owner is fully used.
	ErrSlotsFull = &Error{"slots_full"}
	// ErrInvalidCode: unknown, used or expired code, or bad request.
	ErrInvalidCode = &Error{"invalid_code"}
	// ErrClaim: the claim was refused (capacity, occupancy, account).
	ErrClaim = &Error{"claim_refused"}
	// ErrFreeDevice: this device already used the Free tier's node
	// slot for another account (freebenefit); review can override.
	ErrFreeDevice = &Error{"free_device_used"}
	// ErrFreeMachine: this server already runs another account's
	// Free tier node (freebenefit machine key).
	ErrFreeMachine = &Error{"machine_used"}
	// ErrMachineRequired: a Free tier install sent no machine hash
	// (the current installer always sends it).
	ErrMachineRequired = &Error{"machine_required"}
)

// CodeOf returns the refusal code of err ("unavailable" otherwise).
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "unavailable"
}

// Claimer is hub.Claims.
type Claimer interface {
	ClaimForOwner(owner, orderID, instanceID string) (*licensing.AuthoritySnapshot, error)
}

// Service issues and exchanges install codes and serves release files.
type Service struct {
	DB          *sql.DB
	Claims      Claimer
	Origin      string
	SiteID      string
	Zone        string
	ReceiptKeys map[string]*ecdsa.PublicKey
	ReleaseDir  string
	Now         func() int64
	// FreeDevice enables one Free tier node slot per device and per
	// machine (free_device.go); off = no device check.
	FreeDevice bool
	// Screen matches owner + installer machine hash against the ban
	// blocklist (-14b, bans_guard.go); nil = no fingerprint check.
	Screen func(owner, machine string) error
}

var (
	codeRe  = regexp.MustCompile(`^owi_[0-9a-f]{32}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	assetRe = regexp.MustCompile(`^(node\.sh|SHA256SUMS|latest\.json|openwises-node-[0-9]+\.[0-9]+\.[0-9]+-(linux|container)-(amd64|arm64)\.tar\.gz)$`)
)

// Initialize creates the table.
func (s *Service) Initialize() error {
	for _, q := range Schema {
		if _, err := s.DB.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func missingTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// license picks the owner's active license with a free slot (latest
// entitlement end first). Used slots follow licensing.UsedSlotsSQL (a
// tier license counts only live bindings). Active licenses that are all
// full give ErrSlotsFull; no active license gives ErrNoLicense.
func (s *Service) license(owner string, now int64) (string, error) {
	rows, err := s.DB.Query(`SELECT l.order_id,l.max_instances,`+licensing.UsedSlotsSQL+`
 FROM central_order_licenses l WHERE l.owner_id=? AND l.entitlement_end>? AND l.revision>=1
 ORDER BY l.entitlement_end DESC,l.order_id`, licensing.TierProductRef, now, owner, now)
	if missingTable(err) {
		return "", ErrNoLicense
	}
	if err != nil {
		return "", err
	}
	defer rows.Close()
	active := false
	for rows.Next() {
		var order string
		var max, used int64
		if err := rows.Scan(&order, &max, &used); err != nil {
			return "", err
		}
		active = true
		if used < max {
			return order, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if active {
		return "", ErrSlotsFull
	}
	return "", ErrNoLicense
}

// Issue mints a single-use install code for owner. It returns the code
// (shown once, never stored) and its expiry.
func (s *Service) Issue(owner string) (string, int64, error) {
	if owner == "" {
		return "", 0, ErrNoLicense
	}
	now := s.Now()
	if err := s.banGuard(owner, ""); err != nil {
		return "", 0, err
	}
	order, err := s.license(owner, now)
	if err == ErrSlotsFull {
		// -16: every slot is used, but the command may reinstall one of
		// the account's nodes (a reattach reuses its slot). The code is
		// issued on that node's licence; install-config decides
		// (ExchangeInstall: a new node still gets slots_full there).
		if o := s.liveOrder(owner); o != "" {
			order, err = o, nil
		}
	}
	if err != nil {
		return "", 0, err
	}
	if err := s.freeCheck(owner, order, "", false, now); err != nil {
		return "", 0, err
	}
	return s.mint(owner, order)
}

// mint stores a new single-use code of owner for order.
func (s *Service) mint(owner, order string) (string, int64, error) {
	now := s.Now()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, err
	}
	code := "owi_" + hex.EncodeToString(raw)
	if _, err := s.DB.Exec(`DELETE FROM node_install_codes WHERE expires<=?`, now-86400); err != nil {
		return "", 0, err
	}
	if _, err := s.DB.Exec(`INSERT INTO node_install_codes(code_hash,owner_id,order_id,created,expires) VALUES(?,?,?,?,?)`,
		hashCode(code), owner, order, now, now+CodeTTL); err != nil {
		return "", 0, err
	}
	return code, now + CodeTTL, nil
}

// ParseExchange validates the exchange body: exactly code and
// instance_id, plus the optional machine hash (MachineOf) and
// prior_instance_id (ParseExchangeRequest).
func ParseExchange(body map[string]any) (string, string, error) {
	q, err := ParseExchangeRequest(body)
	if err != nil {
		return "", "", err
	}
	return q.Code, q.InstanceID, nil
}

// Exchange uses up code and claims instanceID for its owner; it
// returns the agent configuration document.
func (s *Service) Exchange(code, instanceID string) ([]byte, error) {
	return s.ExchangeMachine(code, instanceID, "")
}

// ExchangeMachine is Exchange with the installer's machine hash ("" =
// none sent), checked against the Free tier's one-node-per-machine rule.
func (s *Service) ExchangeMachine(code, instanceID, machine string) ([]byte, error) {
	if !codeRe.MatchString(code) || !uuidRe.MatchString(instanceID) {
		return nil, ErrInvalidCode
	}
	now := s.Now()
	h := hashCode(code)
	res, err := s.DB.Exec(`UPDATE node_install_codes SET used_at=?,instance_id=? WHERE code_hash=? AND used_at IS NULL AND expires>?`,
		now, instanceID, h, now)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrInvalidCode
	}
	var owner, order string
	if err := s.DB.QueryRow(`SELECT owner_id,order_id FROM node_install_codes WHERE code_hash=?`, h).Scan(&owner, &order); err != nil {
		return nil, err
	}
	if err := s.banGuard(owner, machine); err != nil {
		return nil, err
	}
	if err := s.freeCheck(owner, order, machine, true, now); err != nil {
		return nil, err
	}
	if err := s.holdIfPilot(h, instanceID, now); err != nil {
		return nil, err
	}
	snap, err := s.Claims.ClaimForOwner(owner, order, instanceID)
	if err != nil || snap == nil {
		return nil, ErrClaim
	}
	// Best effort: the claim stands; the owner can still list the node
	// from its page.
	if err := s.applyDeployHints(h, instanceID, owner, now); err != nil {
		log.Printf("nodeinstall: deploy hints not applied")
	}
	return s.agentConfig(snap.Binding)
}

// jwk is a P-256 public key as the agent's receipt_keys entry.
func jwk(k *ecdsa.PublicKey) map[string]string {
	pad := func(b []byte) string {
		out := make([]byte, 32)
		copy(out[32-len(b):], b)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	return map[string]string{"kty": "EC", "crv": "P-256", "x": pad(k.X.Bytes()), "y": pad(k.Y.Bytes())}
}

// agentConfig is the pinned agent config of a binding; the installer
// adds its local paths (connector, offers_file, orders_dir).
func (s *Service) agentConfig(b licensing.Binding) ([]byte, error) {
	keys := map[string]any{}
	kids := make([]string, 0, len(s.ReceiptKeys))
	for kid := range s.ReceiptKeys {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	for _, kid := range kids {
		keys[kid] = jwk(s.ReceiptKeys[kid])
	}
	return json.Marshal(map[string]any{
		"origin":  s.Origin,
		"site_id": s.SiteID,
		"binding": map[string]string{"owner_id": b.OwnerID, "order_id": b.OrderID,
			"license_id": b.LicenseID, "instance_id": b.InstanceID},
		"receipt_keys":      keys,
		"automatic_network": true,
		"node_zone":         s.Zone,
	})
}

// AssetPath returns the file behind /install/<name> ("" when not
// served).
func (s *Service) AssetPath(name string) string {
	if s == nil || s.ReleaseDir == "" || !assetRe.MatchString(name) {
		return ""
	}
	p := filepath.Join(s.ReleaseDir, name)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	return p
}

// InstallerSHA256 is the sha256 of the served node.sh ("" = not
// released yet).
func (s *Service) InstallerSHA256() string {
	p := s.AssetPath(InstallerName)
	if p == "" {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 1<<20)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Command is the one copy-paste install command for code (Linux).
func (s *Service) Command(code string) string {
	return s.CommandFor(PlatformLinux, code)
}

// CommandTemplate is Command with placeholder in place of the install
// code (the user centre shows it before a code is minted).
func (s *Service) CommandTemplate(placeholder string) string {
	return s.CommandTemplateFor(PlatformLinux, placeholder)
}

// Release is the served latest.json: the node version and the CPU
// architectures it has bundles for.
type Release struct {
	Version         string
	Arches          []string
	InstallerSHA256 string
}

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// Latest reads the served latest.json (nil when absent or invalid).
func (s *Service) Latest() *Release {
	p := s.AssetPath("latest.json")
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) > 1<<16 {
		return nil
	}
	var doc struct {
		Version         string                     `json:"version"`
		InstallerSHA256 string                     `json:"installer_sha256"`
		Bundles         map[string]json.RawMessage `json:"bundles"`
	}
	if json.Unmarshal(raw, &doc) != nil || !versionRe.MatchString(doc.Version) {
		return nil
	}
	out := &Release{Version: doc.Version, InstallerSHA256: doc.InstallerSHA256}
	for _, a := range []string{"amd64", "arm64"} {
		if _, ok := doc.Bundles[a]; ok {
			out.Arches = append(out.Arches, a)
		}
	}
	return out
}
