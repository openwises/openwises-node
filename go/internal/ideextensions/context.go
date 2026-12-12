package ideextensions

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

// Settings are the validated platform settings _worker_context reads. Path
// values are str(pathlib.Path) as the source sees them.
type Settings struct {
	BaseURL          string
	GatewayPublicURL string
	GatewayCmd       []string
	DataDir          string
	ConfigDir        string
	GatewayTimeout   float64
	IDEEnabled       bool
	SSHUserPrefix    string
}

// ErrInvalidURL mirrors urllib.parse ValueError for malformed bracket hosts.
var ErrInvalidURL = errors.New("Invalid IPv6 URL")

var noContext = []string{"--setenv=OPENWISES_MANAGED_CODEX_CONTEXT=0"}

type splitURL struct {
	scheme, netloc, query, fragment string
}

const schemeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

// urlsplit mirrors Python 3.13 urllib.parse.urlsplit (allow_fragments=True).
func urlsplit(url string) (splitURL, error) {
	url = strings.TrimLeft(url, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	for _, b := range []string{"\t", "\r", "\n"} {
		url = strings.ReplaceAll(url, b, "")
	}
	var u splitURL
	if i := strings.IndexByte(url, ':'); i > 0 {
		c := url[0]
		if c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			ok := true
			for _, r := range url[:i] {
				if !strings.ContainsRune(schemeChars, r) {
					ok = false
					break
				}
			}
			if ok {
				u.scheme, url = strings.ToLower(url[:i]), url[i+1:]
			}
		}
	}
	if strings.HasPrefix(url, "//") {
		delim := len(url)
		for _, c := range "/?#" {
			if w := strings.IndexRune(url[2:], c); w >= 0 && w+2 < delim {
				delim = w + 2
			}
		}
		u.netloc, url = url[2:delim], url[delim:]
		open, close := strings.Contains(u.netloc, "["), strings.Contains(u.netloc, "]")
		if open != close {
			return splitURL{}, ErrInvalidURL
		}
		if open && close {
			if err := checkBracketedNetloc(u.netloc); err != nil {
				return splitURL{}, err
			}
		}
	}
	if i := strings.IndexByte(url, '#'); i >= 0 {
		url, u.fragment = url[:i], url[i+1:]
	}
	if i := strings.IndexByte(url, '?'); i >= 0 {
		u.query = url[i+1:]
	}
	return u, nil
}

func rpartitionAt(netloc string) (userinfo string, haveInfo bool, hostinfo string) {
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		return netloc[:i], true, netloc[i+1:]
	}
	return "", false, netloc
}

var ipvFutureRE = regexp.MustCompile(`\Av[a-fA-F0-9]+\..+\z`)

func checkBracketedNetloc(netloc string) error {
	_, _, hostAndPort := rpartitionAt(netloc)
	var hostname string
	if before, bracketed, found := strings.Cut(hostAndPort, "["); found {
		if before != "" {
			return ErrInvalidURL
		}
		h, port, _ := strings.Cut(bracketed, "]")
		if port != "" && !strings.HasPrefix(port, ":") {
			return ErrInvalidURL
		}
		hostname = h
	} else {
		hostname, _, _ = strings.Cut(hostAndPort, ":")
	}
	if strings.HasPrefix(hostname, "v") {
		if !ipvFutureRE.MatchString(hostname) {
			return errors.New("IPvFuture address is invalid")
		}
		return nil
	}
	ip, err := netip.ParseAddr(hostname)
	if err != nil {
		return errors.New("does not appear to be an IPv4 or IPv6 address")
	}
	if ip.Is4() {
		return errors.New("An IPv4 address cannot be in brackets")
	}
	return nil
}

func (u splitURL) username() (string, bool) {
	info, have, _ := rpartitionAt(u.netloc)
	if !have {
		return "", false
	}
	name, _, _ := strings.Cut(info, ":")
	return name, true
}

func (u splitURL) password() (string, bool) {
	info, have, _ := rpartitionAt(u.netloc)
	if !have {
		return "", false
	}
	_, pw, found := strings.Cut(info, ":")
	return pw, found
}

func (u splitURL) hostname() string {
	_, _, hostinfo := rpartitionAt(u.netloc)
	var hostname string
	if _, bracketed, found := strings.Cut(hostinfo, "["); found {
		hostname, _, _ = strings.Cut(bracketed, "]")
	} else {
		hostname, _, _ = strings.Cut(hostinfo, ":")
	}
	if hostname == "" {
		return ""
	}
	h, zone, found := strings.Cut(hostname, "%")
	out := string(pyLower([]rune(h)))
	if found {
		out += "%" + zone
	}
	return out
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Python re IGNORECASE also folds ı/İ with i (ſ and K are already in Go's
// simple-fold orbits for s and k).
var secretArgRE = regexp.MustCompile(`(?i)(?:token|password|secret|api[-_]?key)[=:]`)
var secretFlags = map[string]bool{"--key": true, "--token": true, "--password": true, "--secret": true, "--api-key": true}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 32 {
			return true
		}
	}
	return false
}

// shlexQuote mirrors shlex.quote (unsafe = [^\w@%+=:,./-] with re.ASCII).
func shlexQuote(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
		}
	}
	return s
}

// WorkerContext mirrors _worker_context: carry only validated non-secret
// settings to the extension worker, or OPENWISES_MANAGED_CODEX_CONTEXT=0.
// Declared delta: a non-ASCII netloc (Python's NFKC netloc check is not
// ported without a new module) fails closed to context 0.
func WorkerContext(s Settings) ([]string, error) {
	for _, value := range []string{s.BaseURL, s.GatewayPublicURL} {
		u, err := urlsplit(value)
		if err != nil {
			return nil, err
		}
		if !isASCII(u.netloc) {
			return append([]string(nil), noContext...), nil
		}
		name, _ := u.username()
		pw, _ := u.password()
		if name != "" || pw != "" || u.query != "" || u.fragment != "" || u.hostname() == "" ||
			(u.scheme != "http" && u.scheme != "https") {
			return append([]string(nil), noContext...), nil
		}
	}
	quoted := make([]string, len(s.GatewayCmd))
	for i, a := range s.GatewayCmd {
		folded := strings.NewReplacer("ı", "i", "İ", "i").Replace(a)
		if secretArgRE.MatchString(folded) || secretFlags[string(pyLower([]rune(a)))] || hasControl(a) {
			return append([]string(nil), noContext...), nil
		}
		quoted[i] = shlexQuote(a)
	}
	ide := "0"
	if s.IDEEnabled {
		ide = "1"
	}
	type kv struct{ k, v string }
	values := []kv{
		{"PLATFORM_DATA_DIR", s.DataDir}, {"PLATFORM_CONFIG_DIR", s.ConfigDir},
		{"PLATFORM_BASE_URL", s.BaseURL}, {"PLATFORM_GATEWAY_URL", s.GatewayPublicURL},
		{"PLATFORM_GATEWAY_CMD", strings.Join(quoted, " ")}, {"PLATFORM_GATEWAY_TIMEOUT", pyStrFloat(s.GatewayTimeout)},
		{"PLATFORM_IDE_ENABLED", ide}, {"PLATFORM_SSH_USER_PREFIX", s.SSHUserPrefix},
		{"OPENWISES_MANAGED_CODEX_CONTEXT", "1"},
	}
	out := make([]string, 0, len(values))
	for _, x := range values {
		if hasControl(x.v) {
			return append([]string(nil), noContext...), nil
		}
		out = append(out, "--setenv="+x.k+"="+x.v)
	}
	return out, nil
}
