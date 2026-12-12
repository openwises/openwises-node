// proof.go ports the middleware cores of instance_proof.py and
// visitor_health.py. The WSGI/Starlette bindings (register_instance_proof,
// register_visitor_health) land with the web shell; these pure cores
// carry every gate, the rate windows and the signing contract.
package connectivity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// InstanceProofPath and InstanceProofType are the node proof wire names
// (instance_proof.PATH/TYPE). The pre-rename names were removed on
// 2026-11-13 after both live nodes and the centre used only these.
const InstanceProofPath = "/.well-known/openwises-instance"
const InstanceProofType = "openwises-instance-proof+jwt"

// VisitorHealthPath is visitor_health.PATH.
const VisitorHealthPath = "/.well-known/openwises/health"

// IsInstanceProofPath reports whether path is the node proof path.
func IsInstanceProofPath(path string) bool { return path == InstanceProofPath }

// IsInstanceProofType reports whether typ is the proof JWT type.
func IsInstanceProofType(typ string) bool { return typ == InstanceProofType }

// IsVisitorHealthPath reports whether path is the visitor health path.
func IsVisitorHealthPath(path string) bool { return path == VisitorHealthPath }

// proofTypeFor is the typ a node signs.
func proofTypeFor(string) string { return InstanceProofType }

const visitorHealthBody = `{"status":"ok"}`

var proofChallengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
var proofGenerationPattern = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

// rateLimiter is the shared window counter: reset when now moves
// backwards or the window ages out (>= 60s); allow while count <= limit.
type rateLimiter struct {
	window  float64
	started bool
	count   int
	limit   int
}

func (l *rateLimiter) allow(now float64) bool {
	if !l.started || now < l.window || now-l.window >= 60 {
		l.window = now
		l.count = 0
		l.started = true
	}
	l.count++
	return l.count <= l.limit
}

// ProofOutcome is a middleware decision: Fallback means "pass to the
// next app" (disabled or wrong path, before any credential read).
type ProofOutcome struct {
	Status   int
	Body     string
	Headers  map[string]string
	Fallback bool
}

func jsonOutcome(status int, body string, extra map[string]string) ProofOutcome {
	headers := map[string]string{
		"Content-Type":   "application/json",
		"Cache-Control":  "no-store",
		"Content-Length": strconv.Itoa(len(body)),
	}
	for k, v := range extra {
		headers[k] = v
	}
	return ProofOutcome{Status: status, Body: body, Headers: headers}
}

func notFoundOutcome() ProofOutcome {
	return jsonOutcome(404, `{"error":"not_found"}`, nil)
}

// ProofRequest carries the WSGI fields InstanceProofApp gates on.
type ProofRequest struct {
	Method           string
	Path             string
	Host             string
	Cookie           string
	TransferEncoding string
	ContentLength    string
	QueryString      string
}

// InstanceProof ports instance_proof.InstanceProofApp's core.
type InstanceProof struct {
	Credentials *AgentCredentials
	Enabled     bool
	// AccessGrace keeps the proof available for this long after the agent
	// access token expired (0 = none, the Python behaviour). The agent
	// refreshes the token lazily, a few minutes after it lapsed; the proof is
	// signed with the enrolled instance key and bound to the centre challenge,
	// so the access token only says "the agent is alive".
	AccessGrace time.Duration
	// LockWait retries a credential lock held by the agent (it holds it while
	// refreshing/rewriting the record) for up to this long instead of
	// answering 404 at once (0 = no retry, the Python behaviour).
	LockWait time.Duration
	// WallClock supplies claim seconds (default: time.Now Unix).
	WallClock func() int64
	// MonoClock supplies rate-window seconds (default: monotonic).
	MonoClock func() float64

	limiter rateLimiter
}

func (p *InstanceProof) wallNow() int64 {
	if p.WallClock != nil {
		return p.WallClock()
	}
	return time.Now().Unix()
}

func (p *InstanceProof) monoNow() float64 {
	if p.MonoClock != nil {
		return p.MonoClock()
	}
	return monotonicSeconds()
}

// Handle ports the proof middleware. Any exception past the gates maps
// to 404 not_found, exactly as Python's blanket except.
func (p *InstanceProof) Handle(req ProofRequest) ProofOutcome {
	if !p.Enabled || !IsInstanceProofPath(req.Path) {
		return ProofOutcome{Fallback: true}
	}
	if req.Method != "GET" || req.Cookie != "" || req.TransferEncoding != "" ||
		(req.ContentLength != "" && req.ContentLength != "0") ||
		len(req.QueryString) > 256 {
		return notFoundOutcome()
	}
	params, err := parseStrictQuery(req.QueryString)
	if err != nil || len(params) != 2 {
		return notFoundOutcome()
	}
	challenge, ok1 := params["challenge"]
	generationStr, ok2 := params["generation"]
	if !ok1 || !ok2 || !proofChallengePattern.MatchString(challenge) ||
		!proofGenerationPattern.MatchString(generationStr) {
		return notFoundOutcome()
	}
	generation, err := strconv.ParseInt(generationStr, 10, 64)
	if err != nil {
		return notFoundOutcome()
	}
	if p.limiter.limit == 0 {
		p.limiter.limit = 30
	}
	if !p.limiter.allow(p.monoNow()) {
		return jsonOutcome(429, `{"error":"probe_rate_limited"}`, nil)
	}
	token, err := func() (string, error) {
		var proof string
		err := lockedWait(p.Credentials, p.LockWait, func() error {
			rec, err := p.Credentials.Read()
			if err != nil {
				return err
			}
			phase, _ := rec.Str("phase")
			hostname, hasHostname := rec.Str("connector_hostname")
			expiresAt, _ := rec.Int("access_expires_at")
			nowMs := p.wallNow() * 1000
			if phase != "ready" || !hasHostname || hostname == "" ||
				req.Host != hostname || expiresAt+p.AccessGrace.Milliseconds() <= nowMs {
				return fmt.Errorf("%w: instance proof unavailable", ErrCredentials)
			}
			now := p.wallNow()
			pub, err := PublicJWK(rec)
			if err != nil {
				return err
			}
			pemStr, ok := rec.Str("private_key")
			if !ok {
				return fmt.Errorf("%w: private key required", ErrCredentials)
			}
			key, err := parseECPrivateKeyPEM(pemStr)
			if err != nil {
				return err
			}
			claims := "{" + pyJSONString("iss") + ":" + pyJSONString(p.Credentials.Origin) +
				"," + pyJSONString("site_id") + ":" + pyJSONString(p.Credentials.SiteID) +
				"," + pyJSONString("sub") + ":" + pyJSONString(p.Credentials.Binding.InstanceID) +
				"," + pyJSONString("aud") + ":" + pyJSONString(hostname) +
				"," + pyJSONString("challenge") + ":" + pyJSONString(challenge) +
				"," + pyJSONString("generation") + ":" + strconv.FormatInt(generation, 10) +
				"," + pyJSONString("iat") + ":" + strconv.FormatInt(now, 10) +
				"," + pyJSONString("exp") + ":" + strconv.FormatInt(now+15, 10) + "}"
			header := "{" + pyJSONString("typ") + ":" + pyJSONString(proofTypeFor(req.Path)) +
				"," + pyJSONString("alg") + ":" + pyJSONString("ES256") +
				"," + pyJSONString("jwk") + ":" + jwkJSON(pub) + "}"
			proof, err = signES256(key, header, claims)
			return err
		})
		return proof, err
	}()
	if err != nil {
		return notFoundOutcome()
	}
	body := "{" + pyJSONString("proof") + ":" + pyJSONString(token) + "}"
	return jsonOutcome(200, body, nil)
}

// parseStrictQuery ports parse_qs(strict_parsing=True): every non-empty
// segment needs '=', keys are single-valued, values percent-decoded.
func parseStrictQuery(q string) (map[string]string, error) {
	out := map[string]string{}
	if q == "" {
		return out, nil
	}
	for _, segment := range strings.Split(q, "&") {
		if segment == "" {
			continue
		}
		idx := strings.Index(segment, "=")
		if idx < 0 {
			return nil, fmt.Errorf("strict query pair required")
		}
		key, err := url.QueryUnescape(segment[:idx])
		if err != nil {
			return nil, err
		}
		value, err := url.QueryUnescape(segment[idx+1:])
		if err != nil {
			return nil, err
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("single-valued query required")
		}
		out[key] = value
	}
	return out, nil
}

// signES256 signs a compact JWS with raw R||S (JWS ES256, not ASN.1),
// the same construction credentials.Proof uses.
func signES256(key *ecdsa.PrivateKey, headerJSON, claimsJSON string) (string, error) {
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(claimsJSON))
	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		return "", err
	}
	rb := r.Bytes()
	sb := s.Bytes()
	rp := make([]byte, 32)
	sp := make([]byte, 32)
	copy(rp[32-len(rb):], rb)
	copy(sp[32-len(sb):], sb)
	sig := append(rp, sp...)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// HealthRequest carries the fields VisitorHealthApp gates on.
type HealthRequest struct {
	Method           string
	Path             string
	Host             string
	Cookie           string
	Authorization    string
	QueryString      string
	TransferEncoding string
	ContentLength    string
	Origin           string
}

// VisitorHealth ports visitor_health.VisitorHealthApp's core. The single
// injected Clock drives both the rate window and the access-expiry
// millisecond check (now_ms = int(clock()*1000)); that is the only
// reading under which the pinned exact-expiry gate is deterministic.
type VisitorHealth struct {
	Credentials *AgentCredentials
	Enabled     bool
	Clock       func() float64

	limiter rateLimiter
}

func (h *VisitorHealth) now() float64 {
	if h.Clock != nil {
		return h.Clock()
	}
	return monotonicSeconds()
}

// Handle ports the health middleware.
func (h *VisitorHealth) Handle(req HealthRequest) ProofOutcome {
	if !h.Enabled || !IsVisitorHealthPath(req.Path) {
		return ProofOutcome{Fallback: true}
	}
	if req.Method != "GET" || req.Cookie != "" || req.Authorization != "" ||
		req.QueryString != "" || req.TransferEncoding != "" ||
		(req.ContentLength != "" && req.ContentLength != "0") ||
		(req.Origin != "" && req.Origin != h.Credentials.Origin) {
		return notFoundOutcome()
	}
	if h.limiter.limit == 0 {
		h.limiter.limit = 120
	}
	if !h.limiter.allow(h.now()) {
		return jsonOutcome(429, `{"error":"rate_limited"}`, map[string]string{"Retry-After": "60"})
	}
	ok := func() bool {
		good := false
		_ = h.Credentials.Locked(func() error {
			rec, err := h.Credentials.Read()
			if err != nil {
				return err
			}
			phase, _ := rec.Str("phase")
			hostname, hasHostname := rec.Str("connector_hostname")
			expiresAt, _ := rec.Int("access_expires_at")
			nowMs := int64(h.now() * 1000)
			good = phase == "ready" && hasHostname && hostname != "" &&
				req.Host == hostname && expiresAt > nowMs
			return nil
		})
		return good
	}()
	if !ok {
		return notFoundOutcome()
	}
	extra := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Vary":                   "Origin",
	}
	if req.Origin == h.Credentials.Origin && req.Origin != "" {
		extra["Access-Control-Allow-Origin"] = req.Origin
	}
	return jsonOutcome(200, visitorHealthBody, extra)
}

// lockedWait is AgentCredentials.Locked, retried every 25 ms while another
// holder (the agent) has the lock, for at most wait.
func lockedWait(c *AgentCredentials, wait time.Duration, fn func() error) error {
	deadline := time.Now().Add(wait)
	for {
		err := c.Locked(fn)
		if !IsLockHeld(err) || !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}
