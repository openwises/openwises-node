package nodeconfig

// relays_public.go — the public relay endpoints of the centre (-15s):
//
//	GET  /relay/install.sh  the install/upgrade script (relay_install.sh, a
//	                        copy of deploy/ow-relay/install.sh)
//	POST /relay/v1/enrol    {"code","host"} -> {relay_id,port,centre_pub,
//	                        binary_url,binary_sha256,host,tls_mode,max_sessions}
//	                        (one-time code: single use, RelayCodeTTL, audited)
//	GET  /relay/v1/release  {binary_url,binary_sha256}
//
// The relay binary is published by the release process (reviewed main
// only) at an https URL; the operator writes that URL and its sha256 to
// relay-release.json in the customer runtime root (RelayReleasePath):
//
//	{"binary_url":"https://openwises.com/downloads/ow-relay/ow-relay-linux-amd64-<ver>","binary_sha256":"<64 hex>"}
//
// Without that file both answer 503 relay_release_unavailable, and enrol
// does not use up the code.

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Public relay paths.
const (
	RelayInstallPath = "/relay/install.sh"
	RelayEnrolPath   = "/relay/v1/enrol"
	RelayReleasePath = "/relay/v1/release"
	RelayReleaseFile = "relay-release.json"
)

//go:embed relay_install.sh
var relayInstallScript []byte

var relaySHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RelayRelease reads the published relay binary (url, sha256).
func (s *Service) RelayRelease() (string, string, bool) {
	if s.RelayReleaseFile == "" {
		return "", "", false
	}
	raw, err := os.ReadFile(s.RelayReleaseFile)
	if err != nil || len(raw) > 4096 {
		return "", "", false
	}
	var r struct {
		URL string `json:"binary_url"`
		SHA string `json:"binary_sha256"`
	}
	if json.Unmarshal(raw, &r) != nil || !relaySHARe.MatchString(r.SHA) {
		return "", "", false
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(r.URL) > 300 {
		return "", "", false
	}
	return r.URL, r.SHA, true
}

func relayJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func relayUnavailable(w http.ResponseWriter) {
	relayJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "relay_release_unavailable",
		"message": "No reviewed relay binary is published yet; try again after the next release."})
}

// IsRelayPublicPath reports whether RelayPublic serves the path.
func IsRelayPublicPath(p string) bool {
	return p == RelayInstallPath || p == RelayEnrolPath || p == RelayReleasePath
}

// RelayPublic serves the public relay endpoints.
func (s *Service) RelayPublic(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case RelayInstallPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			relayJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(relayInstallScript)
	case RelayReleasePath:
		if r.Method != http.MethodGet {
			relayJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		u, sha, ok := s.RelayRelease()
		if !ok {
			relayUnavailable(w)
			return
		}
		relayJSON(w, http.StatusOK, map[string]any{"binary_url": u, "binary_sha256": sha})
	case RelayEnrolPath:
		s.relayEnrol(w, r)
	default:
		relayJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	}
}

func (s *Service) relayEnrol(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		relayJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	var req struct {
		Code string `json:"code"`
		Host string `json:"host"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil || json.Unmarshal(raw, &req) != nil {
		relayJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	u, sha, ok := s.RelayRelease()
	if !ok {
		relayUnavailable(w)
		return
	}
	pub, err := s.RelayPublicKey()
	if err != nil {
		relayJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "temporarily_unavailable"})
		return
	}
	id, err := s.claimRelayCode(strings.TrimSpace(req.Code), s.now())
	if err != nil {
		relayJSON(w, http.StatusForbidden, map[string]any{"error": "invalid_code", "message": "The code is wrong, used or expired; make a new one on the relay page."})
		return
	}
	rl, found, err := s.relayByID(id)
	if err != nil || !found {
		relayJSON(w, http.StatusForbidden, map[string]any{"error": "invalid_code"})
		return
	}
	m, _ := s.relayMeta(id)
	host, port := relayHostPort(rl.URL)
	p, _ := strconv.Atoi(port)
	tls := m.TLSMode
	if tls == "" {
		tls = relayTLSFiles
	}
	relayJSON(w, http.StatusOK, map[string]any{"relay_id": id, "port": p, "centre_pub": pub, "binary_url": u, "binary_sha256": sha,
		"host": host, "tls_mode": tls, "max_sessions": 40})
}
