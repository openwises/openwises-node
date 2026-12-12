package cfprovider

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"openwises/platform/internal/connectivity"
)

// Store is the provider's slice of the website accounts store:
// the shared database handle and the settings cipher (Python
// accounts.db / accounts.cipher).
type Store interface {
	DB() *sql.DB
	CipherEncrypt(plaintext []byte) (string, error)
	CipherDecrypt(sealed string) ([]byte, error)
}

var (
	hex32Re   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	zoneRe    = regexp.MustCompile(`^[a-z0-9-]+\.[a-z]{2,63}$`)
	allocRe   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	dnsIDRe   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	connTokRe = regexp.MustCompile(`^[A-Za-z0-9_+/=-]+$`)
)

// Provider is CloudflareProvider: the per-allocation tunnel + DNS
// state machine whose durable record lives, Fernet-sealed, in the
// instance_cloudflare_resources table.
type Provider struct {
	Store   Store
	API     *API
	Account string
	ZoneID  string
	Zone    string
	LockDir string
	Enabled bool
	// Rand is the entropy seam for tunnel secrets (Python
	// secrets.token_bytes); tests inject fixed bytes.
	Rand io.Reader
	// Now is the deadline clock seam.
	Now func() time.Time
}

func NewProvider(store Store, api *API, accountID, zoneID, zone, lockDir string, enabled bool) (*Provider, error) {
	if !hex32Re.MatchString(accountID) || !hex32Re.MatchString(zoneID) || !zoneRe.MatchString(zone) {
		return nil, errors.New("Explicit first-level provider scope required")
	}
	return &Provider{
		Store: store, API: api, Account: accountID, ZoneID: zoneID,
		Zone: zone, LockDir: lockDir, Enabled: enabled,
	}, nil
}

// TimeoutSeconds mirrors the Python class attribute.
func (p *Provider) TimeoutSeconds() float64 { return 3 }

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Provider) deadline() time.Time { return p.now().Add(3 * time.Second) }

func (p *Provider) call(method, path string, payload any, params map[string]string, deadline time.Time) (any, error) {
	return p.API.Request(method, path, payload, params, deadline)
}

// VerifyScope is the startup self-check (audit #10): prove the
// configured credential can read the configured account and zone
// before the publication chain trusts it.
func (p *Provider) VerifyScope() error {
	if !p.Enabled {
		return providerError("provider_disabled")
	}
	dl := p.deadline()
	v, err := p.call("GET", p.path(""), nil, nil, dl)
	if err != nil {
		return err
	}
	if _, ok := v.([]any); !ok {
		return providerError("")
	}
	v, err = p.call("GET", "/zones/"+p.ZoneID+"/dns_records",
		nil, map[string]string{"per_page": "1", "page": "1"}, dl)
	if err != nil {
		return err
	}
	if _, ok := v.([]any); !ok {
		return providerError("")
	}
	return nil
}

// Initialize creates the durable resources table.
func (p *Provider) Initialize() error {
	if !p.Enabled {
		return providerError("provider_disabled")
	}
	_, err := p.Store.DB().Exec(`CREATE TABLE IF NOT EXISTS instance_cloudflare_resources(
		allocation TEXT PRIMARY KEY,envelope TEXT NOT NULL)`)
	return err
}

// locked runs fn under the per-allocation private file lock,
// enforcing the same directory/file posture as Python.
func (p *Provider) locked(allocation string, fn func() error) error {
	if !p.Enabled {
		return providerError("provider_disabled")
	}
	if !allocRe.MatchString(allocation) {
		return providerError("invalid_provider_context")
	}
	resolved, err := filepath.EvalSymlinks(p.LockDir)
	if err != nil || !filepath.IsAbs(p.LockDir) || resolved != p.LockDir {
		return providerError("private_lock_directory_required")
	}
	dir, err := os.OpenFile(p.LockDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return providerError("private_lock_directory_required")
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return providerError("private_lock_directory_required")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() || info.Mode().Perm() != 0o700 {
		return providerError("private_lock_directory_required")
	}
	lockPath := filepath.Join(p.LockDir, allocation+".lock")
	lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return providerError("private_lock_required")
	}
	defer lock.Close()
	li, err := lock.Stat()
	if err != nil {
		return providerError("private_lock_required")
	}
	lst, ok := li.Sys().(*syscall.Stat_t)
	if !ok || !li.Mode().IsRegular() || int(lst.Uid) != os.Getuid() ||
		li.Mode().Perm() != 0o600 || lst.Nlink != 1 {
		return providerError("private_lock_required")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return providerError("provider_busy")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return fn()
}

func (p *Provider) read(allocation string) (map[string]any, error) {
	row := p.Store.DB().QueryRow(
		`SELECT envelope FROM instance_cloudflare_resources WHERE allocation=?`, allocation)
	var sealed string
	if err := row.Scan(&sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	plain, err := p.Store.CipherDecrypt(sealed)
	if err != nil {
		return nil, err
	}
	var value map[string]any
	if err := json.Unmarshal(plain, &value); err != nil {
		return nil, err
	}
	if strOf(value, "allocation") != allocation || strOf(value, "account") != p.Account ||
		strOf(value, "zone_id") != p.ZoneID || strOf(value, "zone") != p.Zone {
		return nil, providerError("provider_scope_changed")
	}
	return value, nil
}

func (p *Provider) save(value map[string]any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	sealed, err := p.Store.CipherEncrypt(raw)
	if err != nil {
		return err
	}
	_, err = p.Store.DB().Exec(`INSERT INTO instance_cloudflare_resources VALUES(?,?)
		ON CONFLICT(allocation) DO UPDATE SET envelope=excluded.envelope`,
		strOf(value, "allocation"), sealed)
	return err
}

func (p *Provider) path(resource string) string {
	return "/accounts/" + p.Account + "/cfd_tunnel" + resource
}

func (p *Provider) newSecret() (string, error) {
	src := p.Rand
	if src == nil {
		src = rand.Reader
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(src, buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func (p *Provider) owned(value map[string]any, deadline time.Time) (map[string]any, error) {
	v, err := p.call("GET", p.path("/"+strOf(value, "id")), nil, nil, deadline)
	if err != nil {
		return nil, err
	}
	tunnel, ok := v.(map[string]any)
	if !ok || strOf(tunnel, "id") != strOf(value, "id") ||
		strOf(tunnel, "account_tag") != p.Account || strOf(tunnel, "name") != strOf(value, "name") ||
		strOf(tunnel, "config_src") != "cloudflare" || truthy(tunnel["deleted_at"]) {
		return nil, providerError("provider_resource_changed")
	}
	return tunnel, nil
}

// Ensure converges one allocation to a ready tunnel + CNAME and
// returns the connector delivery (Python CloudflareProvider.ensure).
func (p *Provider) Ensure(allocation, hostname, device, origin, operation string) (map[string]any, error) {
	if !connectivity.ValidHostname(hostname, p.Zone) || origin != "http://127.0.0.1:8765" ||
		len(device) < 1 || len(device) > 200 || !allocRe.MatchString(operation) {
		return nil, providerError("invalid_provider_context")
	}
	deadline := p.deadline()
	var out map[string]any
	err := p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil {
			return err
		}
		if value == nil {
			name := "openwises-" + allocation
			existing, err := p.call("GET", p.path(""), nil,
				map[string]string{"name": name, "is_deleted": "false"}, deadline)
			if err != nil {
				return err
			}
			if arr, ok := existing.([]any); !ok || len(arr) != 0 {
				return providerError("provider_name_conflict")
			}
			secret, err := p.newSecret()
			if err != nil {
				return err
			}
			value = map[string]any{
				"allocation": allocation, "account": p.Account, "zone_id": p.ZoneID,
				"zone": p.Zone, "hostname": hostname, "origin": origin, "name": name,
				"phase": "create_intent", "device": device, "secret": secret,
			}
			if err := p.save(value); err != nil { // Durable intent wins over an uncertain remote response.
				return err
			}
			tunnelRaw, err := p.call("POST", p.path(""), map[string]any{
				"name": name, "config_src": "cloudflare", "tunnel_secret": secret,
			}, nil, deadline)
			if err != nil {
				return err
			}
			tunnel, _ := tunnelRaw.(map[string]any)
			ident := strOf(tunnel, "id")
			if !uuidRe.MatchString(ident) {
				return providerError("ambiguous_tunnel_create")
			}
			value["id"] = ident
			value["phase"] = "configure"
			if err := p.save(value); err != nil {
				return err
			}
		}
		// A legacy name (the node moved to its ows name) is the same
		// allocation: the registry may still ask with it until it moved.
		if _, legacy := legacyHosts(value)[hostname]; (strOf(value, "hostname") != hostname && !legacy) ||
			strOf(value, "origin") != origin {
			return providerError("provider_scope_changed")
		}
		if err := p.resolveIntent(value, device, deadline); err != nil {
			return err
		}
		if _, err := p.owned(value, deadline); err != nil {
			return err
		}
		// A disable interrupted after saving "disabling" (its PUT/PATCH/DELETE
		// failed) re-enables the same way as a finished one (Hanoi 11-24).
		if ph := strOf(value, "phase"); strOf(value, "device") != device || ph == "disabled" || ph == "disabling" {
			if strOf(value, "phase") != "rotate" {
				secret, err := p.newSecret()
				if err != nil {
					return err
				}
				value["phase"] = "rotate"
				value["next_device"] = device
				value["secret"] = secret
				if err := p.save(value); err != nil {
					return err
				}
			}
			if strOf(value, "next_device") != device {
				return providerError("device_rotation_in_progress")
			}
		}
		if strOf(value, "phase") == "rotate" {
			if _, err := p.call("PATCH", p.path("/"+strOf(value, "id")),
				map[string]any{"tunnel_secret": strOf(value, "secret")}, nil, deadline); err != nil {
				return err
			}
			// Rotation alone does NOT disconnect already-running old connectors.
			if _, err := p.call("DELETE", p.path("/"+strOf(value, "id")+"/connections"), nil, nil, deadline); err != nil {
				return err
			}
			value["device"] = value["next_device"]
			delete(value, "next_device")
			value["phase"] = "configure"
			if err := p.save(value); err != nil {
				return err
			}
		}
		if strOf(value, "phase") == "configure" {
			if _, err := p.call("PUT", p.path("/"+strOf(value, "id")+"/configurations"),
				p.stateIngress(value, strOf(value, "hostname"), sortedKeys(ideState(value))), nil, deadline); err != nil {
				return err
			}
			value["phase"] = "dns"
			if err := p.save(value); err != nil {
				return err
			}
		}
		if strOf(value, "phase") == "dns" {
			path := "/zones/" + p.ZoneID + "/dns_records"
			records, err := p.call("GET", path, nil, map[string]string{"name": hostname}, deadline)
			if err != nil {
				return err
			}
			if dnsID := strOf(value, "dns_id"); dnsID != "" {
				if !dnsMatches(records, value) {
					return providerError("provider_dns_changed")
				}
			} else {
				if arr, ok := records.([]any); !ok || len(arr) != 0 {
					return providerError("provider_dns_conflict")
				}
				value["phase"] = "dns_intent"
				if err := p.save(value); err != nil {
					return err
				}
				recRaw, err := p.call("POST", path, map[string]any{
					"type": "CNAME", "name": hostname,
					"content": strOf(value, "id") + ".cfargotunnel.com",
					"proxied": true, "ttl": int64(1),
				}, nil, deadline)
				if err != nil {
					return err
				}
				record, _ := recRaw.(map[string]any)
				if !dnsIDRe.MatchString(strOf(record, "id")) {
					return providerError("ambiguous_dns_create")
				}
				value["dns_id"] = strOf(record, "id")
			}
			value["phase"] = "ready"
			if err := p.save(value); err != nil {
				return err
			}
		}
		if strOf(value, "phase") != "ready" {
			return providerError("")
		}
		records, err := p.call("GET", "/zones/"+p.ZoneID+"/dns_records",
			nil, map[string]string{"name": strOf(value, "hostname")}, deadline)
		if err != nil {
			return err
		}
		if !dnsMatches(records, value) {
			return providerError("provider_dns_changed")
		}
		tokRaw, err := p.call("GET", p.path("/"+strOf(value, "id")+"/token"), nil, nil, deadline)
		if err != nil {
			return err
		}
		connTok, ok := tokRaw.(string)
		if !ok || len(connTok) < 16 || len(connTok) > 8192 || !connTokRe.MatchString(connTok) {
			return providerError("invalid_connector_token")
		}
		status, err := p.owned(value, deadline)
		if err != nil {
			return err
		}
		out = map[string]any{
			"tunnel_id": strOf(value, "id"), "hostname": hostname,
			"token": connTok, "connected": strOf(status, "status") == "healthy",
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Disable revokes one allocation (Python CloudflareProvider.disable):
// desired revocation is persisted first, and retries always repeat
// the safe remote revocation.
func (p *Provider) Disable(allocation string) error {
	deadline := p.deadline()
	return p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil {
			return err
		}
		if value == nil {
			return nil
		}
		if _, has := value["id"]; !has {
			// A create whose answer was lost: adopt the tunnel by name
			// when it exists (nothing remote to revoke otherwise).
			if err := p.adoptByName(value, deadline); err != nil {
				return err
			}
			if _, has := value["id"]; !has {
				return nil
			}
		}
		if _, err := p.owned(value, deadline); err != nil {
			return err
		}
		if strOf(value, "phase") != "disabling" {
			secret, err := p.newSecret()
			if err != nil {
				return err
			}
			value["phase"] = "disabling"
			value["secret"] = secret
			if err := p.save(value); err != nil {
				return err
			}
		}
		if _, err := p.call("PUT", p.path("/"+strOf(value, "id")+"/configurations"),
			map[string]any{"config": map[string]any{"ingress": []any{
				map[string]any{"service": "http_status:404"},
			}}}, nil, deadline); err != nil {
			return err
		}
		if _, err := p.call("PATCH", p.path("/"+strOf(value, "id")),
			map[string]any{"tunnel_secret": strOf(value, "secret")}, nil, deadline); err != nil {
			return err
		}
		if _, err := p.call("DELETE", p.path("/"+strOf(value, "id")+"/connections"), nil, nil, deadline); err != nil {
			return err
		}
		// IDE hostnames go with the tunnel (no-op without any).
		if err := p.disableIDE(value); err != nil {
			return err
		}
		value["phase"] = "disabled"
		return p.save(value)
	})
}

func dnsMatches(records any, value map[string]any) bool {
	arr, ok := records.([]any)
	if !ok || len(arr) != 1 {
		return false
	}
	rec, ok := arr[0].(map[string]any)
	if !ok {
		return false
	}
	expect := map[string]any{
		"id": strOf(value, "dns_id"), "type": "CNAME", "name": strOf(value, "hostname"),
		"content": strOf(value, "id") + ".cfargotunnel.com", "proxied": true,
	}
	for k, want := range expect {
		if rec[k] != want {
			return false
		}
	}
	return true
}

func strOf(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

// adoptByName finds the allocation's tunnel by its unique name after a
// create whose answer was lost (phase create_intent): exactly one live
// tunnel is adopted (id saved); none leaves the value without an id;
// more than one still needs a person.
func (p *Provider) adoptByName(value map[string]any, deadline time.Time) error {
	existing, err := p.call("GET", p.path(""), nil, map[string]string{"name": strOf(value, "name"), "is_deleted": "false"}, deadline)
	if err != nil {
		return err
	}
	arr, ok := existing.([]any)
	if !ok || len(arr) > 1 {
		return providerError("ambiguous_create_requires_review")
	}
	if len(arr) == 0 {
		return nil
	}
	t, _ := arr[0].(map[string]any)
	ident := strOf(t, "id")
	if !uuidRe.MatchString(ident) || strOf(t, "name") != strOf(value, "name") {
		return providerError("ambiguous_create_requires_review")
	}
	value["id"] = ident
	return nil
}

// resolveIntent settles an interrupted create (owner 2026-11-21: no
// manual review for the common case). create_intent: the tunnel found by
// name is adopted and its secret set again (phase rotate, same device);
// with no tunnel the create is sent again with the stored secret.
// dns_intent: the one CNAME to this tunnel is adopted; with none the DNS
// step runs again. Anything else ambiguous still stops for review.
func (p *Provider) resolveIntent(value map[string]any, device string, deadline time.Time) error {
	switch strOf(value, "phase") {
	case "create_intent":
		if err := p.adoptByName(value, deadline); err != nil {
			return err
		}
		if _, has := value["id"]; has {
			secret, err := p.newSecret()
			if err != nil {
				return err
			}
			value["phase"], value["next_device"], value["secret"] = "rotate", device, secret
			return p.save(value)
		}
		tunnelRaw, err := p.call("POST", p.path(""), map[string]any{
			"name": strOf(value, "name"), "config_src": "cloudflare", "tunnel_secret": strOf(value, "secret"),
		}, nil, deadline)
		if err != nil {
			return err
		}
		tunnel, _ := tunnelRaw.(map[string]any)
		ident := strOf(tunnel, "id")
		if !uuidRe.MatchString(ident) {
			return providerError("ambiguous_tunnel_create")
		}
		value["id"], value["phase"] = ident, "configure"
		return p.save(value)
	case "dns_intent":
		records, err := p.call("GET", "/zones/"+p.ZoneID+"/dns_records", nil, map[string]string{"name": strOf(value, "hostname")}, deadline)
		if err != nil {
			return err
		}
		arr, ok := records.([]any)
		if !ok || len(arr) > 1 {
			return providerError("ambiguous_create_requires_review")
		}
		if len(arr) == 0 {
			value["phase"] = "dns"
			return p.save(value)
		}
		r, _ := arr[0].(map[string]any)
		if strOf(r, "type") != "CNAME" || strOf(r, "content") != strOf(value, "id")+".cfargotunnel.com" || !dnsIDRe.MatchString(strOf(r, "id")) {
			return providerError("ambiguous_create_requires_review")
		}
		value["dns_id"], value["phase"] = strOf(r, "id"), "ready"
		return p.save(value)
	}
	return nil
}
