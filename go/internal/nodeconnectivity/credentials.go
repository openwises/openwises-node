// credentials.go is a behavior-equivalent Go port of
// platform/app/openwises_connectivity/agent_credentials.py (163 lines).
//
// The safety semantics are pinned, not approximated: an uncertain
// rotation/exchange result is durably locked (phase 'rotating' or
// 'exchanging') and never replayed; initialize() never resets an existing
// record; clock rollback is refused before any durable replacement; the
// credential file and its parent directory keep private permissions and
// the file is never followed through a symlink.
package connectivity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// ProofPaths is the exact DPoP proof allowlist. The first six entries are
// the baseline; the last two are the F1 freeze-touch extension declared by
// Codex's operator-grant HTTP scope (2026-11-04): the guard is preserved,
// only these two literal paths are added, no generic paths, no bypass.
// Order matches the Python literal, which the proof-whitelist fixture
// pins byte-for-byte; OffersPath (issue #8) and OrdersPath (#39 phase
// B), Go agent only with no Python counterpart, are appended last.
var ProofPaths = []string{
	licensing.EnrollPath,
	licensing.TokenPath,
	licensing.HeartbeatPath,
	"/instance/v1/network-report",
	"/instance/v1/connector",
	AuthorizationResultPath,
	OperatorGrantPollPath,
	OperatorGrantAckPath,
	OffersPath,
	OrdersPath,
	NodeConfigPath, // marketplace phase 2 (node settings)
}

// OperatorGrantPollPath and OperatorGrantAckPath are the operator-grant
// poll/ack resource URLs (Codex operator_grant_client.POLL/ACK).
const (
	OperatorGrantPollPath = "/instance/v1/operator-grants/poll"
	OperatorGrantAckPath  = "/instance/v1/operator-grants/ack"
)

var validPhases = map[string]bool{
	"new": true, "pending": true, "ready": true, "rotating": true, "exchanging": true,
}

var accessTokenPattern = regexp.MustCompile(`^wi_at_[A-Za-z0-9_-]{32,128}$`)
var refreshTokenPattern = regexp.MustCompile(`^wi_rt_[A-Za-z0-9_-]{32,128}$`)

// AgentCredentials ports agent_credentials.AgentCredentials.
type AgentCredentials struct {
	Path    string
	Origin  string
	SiteID  string
	Binding *licensing.Binding
	Clock   func() float64
	// PendingGrant (node 1.0.19, owner rebind): a refresh answered for
	// another subject is kept as pending_grant instead of rejected
	// (pending_grant.go). Only the running agent turns it on.
	PendingGrant bool

	// KeyGen and Random are injection points for deterministic fixtures.
	// Defaults use crypto/rand. Signing randomness always uses crypto/rand:
	// ECDSA signatures are verified, never byte-compared.
	KeyGen func() (*ecdsa.PrivateKey, error)
	Random func(n int) ([]byte, error)

	context *Record
}

// NewAgentCredentials validates the pinned instance context: a valid
// binding, a canonical UUID site id and a canonical HTTPS origin.
func NewAgentCredentials(path, origin, siteID string, binding *licensing.Binding, clock func() float64) (*AgentCredentials, error) {
	if !licensing.ValidBinding(binding) {
		return nil, fmt.Errorf("%w: valid binding required", ErrCredentials)
	}
	if !CanonicalUUID(siteID) {
		return nil, fmt.Errorf("%w: canonical site id required", ErrCredentials)
	}
	canonical, err := licensing.CanonicalOrigin(origin)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	bindingRec := NewRecord()
	bindingRec.Set("owner_id", binding.OwnerID)
	bindingRec.Set("order_id", binding.OrderID)
	bindingRec.Set("license_id", binding.LicenseID)
	bindingRec.Set("instance_id", binding.InstanceID)
	ctx := NewRecord()
	ctx.Set("origin", canonical)
	ctx.Set("site_id", siteID)
	ctx.Set("binding", bindingRec)
	return &AgentCredentials{
		Path: path, Origin: canonical, SiteID: siteID, Binding: binding,
		Clock: clock, context: ctx,
		KeyGen: func() (*ecdsa.PrivateKey, error) {
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		},
		Random: func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := rand.Read(b)
			return b, err
		},
	}, nil
}

// OpenPrivateFile ports agent_credentials._open: O_NOFOLLOW|O_NONBLOCK
// plus the caller's flags, mode 0600 on create, then fstat gates (regular
// file, uid-owned, mode & 0077 == 0, single link). Any failure is
// ErrCredentials.
func OpenPrivateFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	sysst, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || sysst.Uid != uint32(os.Getuid()) ||
		st.Mode().Perm()&0o077 != 0 || sysst.Nlink != 1 {
		f.Close()
		return nil, fmt.Errorf("%w: private regular file required", ErrCredentials)
	}
	return f, nil
}

// CheckPrivateParent ports agent_credentials._parent: the parent must be
// absolute, fully resolved (no symlinks), a directory, uid-owned and
// private (mode & 0077 == 0).
func CheckPrivateParent(path string) error {
	parent := filepath.Dir(path)
	if !filepath.IsAbs(parent) {
		return fmt.Errorf("%w: absolute credential parent required", ErrCredentials)
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if resolved != filepath.Clean(parent) {
		return fmt.Errorf("%w: credential parent must resolve to itself", ErrCredentials)
	}
	st, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	sysst, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || sysst.Uid != uint32(os.Getuid()) ||
		st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: private credential parent required", ErrCredentials)
	}
	return nil
}

// FsyncDir fsyncs a directory after a rename, as the Python write paths do.
func FsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return nil
}

func equalContext(a, b *Record) bool {
	if a == nil || b == nil {
		return a == b
	}
	for _, k := range []string{"origin", "site_id"} {
		av, aok := a.Str(k)
		bv, bok := b.Str(k)
		if !aok || !bok || av != bv {
			return false
		}
	}
	ab, aok := a.Get("binding")
	bb, bok := b.Get("binding")
	ar, aok2 := ab.(*Record)
	br, bok2 := bb.(*Record)
	if !aok || !bok || !aok2 || !bok2 {
		return false
	}
	for _, k := range []string{"owner_id", "order_id", "license_id", "instance_id"} {
		av, aok := ar.Str(k)
		bv, bok := br.Str(k)
		if !aok || !bok || av != bv {
			return false
		}
	}
	return true
}

// Locked ports agent_credentials.locked: an exclusive non-blocking flock
// on <path>.lock, held for fn. It is non-reentrant across processes and
// within one process (a second flock on a fresh descriptor conflicts).
func (c *AgentCredentials) Locked(fn func() error) error {
	if err := CheckPrivateParent(c.Path); err != nil {
		return err
	}
	f, err := OpenPrivateFile(c.Path+".lock", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, errLockHeld)
	}
	return fn()
}

// Read ports agent_credentials.read: private open, 32 KiB cap, strict
// ordered JSON, then the full record validation (version, context,
// phase, integer max_seen_at, no clock rollback, parseable P-256 key).
func (c *AgentCredentials) Read() (*Record, error) {
	f, err := OpenPrivateFile(c.Path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil || len(raw) > 32768 {
		return nil, fmt.Errorf("%w: credential record too large", ErrCredentials)
	}
	v, err := ParseOrderedJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	rec, ok := v.(*Record)
	if !ok {
		return nil, fmt.Errorf("%w: credential record must be an object", ErrCredentials)
	}
	version, ok := rec.Int("version")
	if !ok || version != 1 {
		return nil, fmt.Errorf("%w: credential record version required", ErrCredentials)
	}
	ctx, ok := rec.Get("context")
	ctxRec, ok2 := ctx.(*Record)
	if !ok || !ok2 || !equalContext(ctxRec, c.context) {
		return nil, fmt.Errorf("%w: credential context mismatch", ErrCredentials)
	}
	phase, ok := rec.Str("phase")
	if !ok || !validPhases[phase] {
		return nil, fmt.Errorf("%w: credential phase required", ErrCredentials)
	}
	maxSeen, ok := rec.Int("max_seen_at")
	if !ok {
		return nil, fmt.Errorf("%w: integer max_seen_at required", ErrCredentials)
	}
	if int64(c.Clock()) < maxSeen {
		return nil, fmt.Errorf("%w: credential clock rollback", ErrCredentials)
	}
	pemStr, ok := rec.Str("private_key")
	if !ok {
		return nil, fmt.Errorf("%w: private key required", ErrCredentials)
	}
	if _, err := parseECPrivateKeyPEM(pemStr); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	// #26 F1 S3: a rotation record is only valid on a rotating record
	// and must have the exact persisted shape (RotationOf).
	if rec.Has("rot") {
		if phase != "rotating" {
			return nil, fmt.Errorf("%w: rotation record outside rotating", ErrCredentials)
		}
		if _, _, err := RotationOf(rec); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

// Write ports agent_credentials.write: the caller holds the lock; the
// context must match; an existing file is read first (refusing clock
// rollback before any durable replacement); max_seen_at is refreshed;
// the record is written via a private temp file, fsync, rename and
// directory fsync.
func (c *AgentCredentials) Write(rec *Record) error {
	ctx, ok := rec.Get("context")
	ctxRec, ok2 := ctx.(*Record)
	if !ok || !ok2 || !equalContext(ctxRec, c.context) {
		return fmt.Errorf("%w: credential context mismatch", ErrCredentials)
	}
	if _, err := os.Lstat(c.Path); err == nil {
		disk, err := c.Read()
		if err != nil {
			return err
		}
		// Crash safety: never let an older record overwrite a newer one.
		// Every durable write stamps max_seen_at; a record that was read
		// (or last written) before the stored one carries an older stamp
		// and is refused. The record format stays byte-identical.
		diskSeen, _ := disk.Int("max_seen_at")
		if recSeen, ok := rec.Int("max_seen_at"); ok && recSeen < diskSeen {
			return ErrStaleCredentialWrite
		}
	}
	now := int64(c.Clock())
	if cur, ok := rec.Int("max_seen_at"); ok && now < cur {
		return fmt.Errorf("%w: credential clock rollback", ErrCredentials)
	}
	rec.Set("max_seen_at", now)
	suffix, err := c.tokenHex(12)
	if err != nil {
		return err
	}
	tmp := c.Path + ".tmp-" + suffix
	f, err := OpenPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		f.Close()
		if !renamed {
			os.Remove(tmp)
		}
	}()
	raw, err := rec.MarshalJSON()
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.Path); err != nil {
		return err
	}
	renamed = true
	return FsyncDir(filepath.Dir(c.Path))
}

func (c *AgentCredentials) tokenURLSafe(n int) (string, error) {
	raw, err := c.Random(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (c *AgentCredentials) tokenHex(n int) (string, error) {
	raw, err := c.Random(n)
	if err != nil {
		return "", err
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, 2*n)
	for _, b := range raw {
		out = append(out, hexdigits[b>>4], hexdigits[b&0x0f])
	}
	return string(out), nil
}

func cloneRecord(r *Record) *Record {
	out := NewRecord()
	for _, k := range r.Keys() {
		v, _ := r.Get(k)
		if nested, ok := v.(*Record); ok {
			out.Set(k, cloneRecord(nested))
		} else {
			out.Set(k, v)
		}
	}
	return out
}

// Initialize ports agent_credentials.initialize: under the lock, an
// existing file is returned as-is (an uncertain rotation is never
// reset); otherwise a fresh P-256 key and record are written.
func (c *AgentCredentials) Initialize() (string, error) {
	var phase string
	err := c.Locked(func() error {
		if _, err := os.Lstat(c.Path); err == nil {
			rec, err := c.Read()
			if err != nil {
				return err
			}
			p, _ := rec.Str("phase")
			phase = p
			return nil
		}
		key, err := c.KeyGen()
		if err != nil {
			return err
		}
		pemBytes, err := marshalPKCS8PEM(key)
		if err != nil {
			return err
		}
		verifier, err := c.tokenURLSafe(48)
		if err != nil {
			return err
		}
		state, err := c.tokenURLSafe(32)
		if err != nil {
			return err
		}
		rec := NewRecord()
		rec.Set("version", int64(1))
		rec.Set("context", cloneRecord(c.context))
		rec.Set("phase", "new")
		rec.Set("private_key", string(pemBytes))
		rec.Set("verifier", verifier)
		rec.Set("state", state)
		rec.Set("nonce", nil)
		rec.Set("max_seen_at", int64(c.Clock()))
		if err := c.Write(rec); err != nil {
			return err
		}
		// 1.0.14: a fresh record after a removal (node-removed.json)
		// is a new installation; the marker goes.
		c.clearNodeRemoved()
		phase = "new"
		return nil
	})
	return phase, err
}

// PrepareRecovery ports agent_credentials.prepare_recovery: under the
// lock, a fresh key and challenge values replace the record, phase
// returns to 'new' with recovery set, and any grant material is dropped.
func (c *AgentCredentials) PrepareRecovery() error {
	return c.Locked(func() error {
		rec, err := c.Read()
		if err != nil {
			return err
		}
		key, err := c.KeyGen()
		if err != nil {
			return err
		}
		pemBytes, err := marshalPKCS8PEM(key)
		if err != nil {
			return err
		}
		verifier, err := c.tokenURLSafe(48)
		if err != nil {
			return err
		}
		state, err := c.tokenURLSafe(32)
		if err != nil {
			return err
		}
		rec.Set("private_key", string(pemBytes))
		rec.Set("phase", "new")
		rec.Set("verifier", verifier)
		rec.Set("state", state)
		rec.Set("nonce", nil)
		rec.Set("recovery", true)
		rec.Pop("access")
		rec.Pop("refresh")
		rec.Pop("access_expires_at")
		rec.Pop("request_id")
		// #26 F1 S3 N2: a (failed) rotation record only belongs to a
		// rotating record; drop it in this same durable write so the
		// recovered phase=new record passes the strict Read gate.
		rec.Pop("rot")
		return c.Write(rec)
	})
}

func parseECPrivateKeyPEM(pemStr string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if ec, ok := key.(*ecdsa.PrivateKey); ok && ec.Curve == elliptic.P256() {
			return ec, nil
		}
		return nil, fmt.Errorf("not a P-256 private key")
	}
	if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		if ec.Curve == elliptic.P256() {
			return ec, nil
		}
	}
	return nil, fmt.Errorf("unparseable EC private key")
}

func marshalPKCS8PEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PublicJWK ports agent_credentials.public_jwk: {kty, crv, x, y} with
// base64url 32-byte big-endian coordinates.
func PublicJWK(rec *Record) (map[string]any, error) {
	pemStr, ok := rec.Str("private_key")
	if !ok {
		return nil, fmt.Errorf("%w: private key required", ErrCredentials)
	}
	key, err := parseECPrivateKeyPEM(pemStr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	x := key.PublicKey.X.Bytes()
	y := key.PublicKey.Y.Bytes()
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	copy(xb[32-len(x):], x)
	copy(yb[32-len(y):], y)
	return map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(xb),
		"y": base64.RawURLEncoding.EncodeToString(yb),
	}, nil
}

// Parameters ports agent_credentials.parameters: the PKCE/DPoP enrollment
// parameters for the instance profile.
func (c *AgentCredentials) Parameters(rec *Record) (map[string]any, error) {
	verifier, ok := rec.Str("verifier")
	if !ok {
		return nil, fmt.Errorf("%w: verifier required", ErrCredentials)
	}
	state, ok := rec.Str("state")
	if !ok {
		return nil, fmt.Errorf("%w: state required", ErrCredentials)
	}
	chal, err := identity.Challenge(verifier)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	pub, err := PublicJWK(rec)
	if err != nil {
		return nil, err
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return map[string]any{
		"client_id":             identity.RenamedInstanceClientID,
		"redirect_uri":          identity.RenamedInstanceCallback,
		"code_challenge_method": "S256",
		"code_challenge":        chal,
		"state":                 state,
		"dpop_jkt":              thumb,
		"scope":                 "license:heartbeat",
	}, nil
}

// Proof ports agent_credentials.proof: an ES256 DPoP JWT for one of the
// allowlisted paths only. The header (sorted keys, as PyJWT) and claim
// order (jti, iat, htm, htu, nonce?, ath?) match PyJWT's serialization
// of the Python dicts byte for byte; the raw r||s signature verifies,
// it is never byte-compared (ECDSA is randomized).
func (c *AgentCredentials) Proof(rec *Record, path string, access *string) (string, error) {
	allowed := false
	for _, p := range ProofPaths {
		if p == path {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("%w: DPoP path not allowlisted", ErrCredentials)
	}
	jti, err := c.tokenURLSafe(24)
	if err != nil {
		return "", err
	}
	pemStr, ok := rec.Str("private_key")
	if !ok {
		return "", fmt.Errorf("%w: private key required", ErrCredentials)
	}
	key, err := parseECPrivateKeyPEM(pemStr)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	pub, err := PublicJWK(rec)
	if err != nil {
		return "", err
	}
	// PyJWT 2.x encodes the JOSE header with sort_keys=True: alg, jwk
	// (crv, kty, x, y), typ. The center parses rather than byte-compares,
	// but the bytes now equal Python's (golden python_agent_golden.json).
	header := "{" + pyJSONString("alg") + ":" + pyJSONString("ES256") +
		"," + pyJSONString("jwk") + ":" + jwkJSONSorted(pub) +
		"," + pyJSONString("typ") + ":" + pyJSONString("dpop+jwt") + "}"
	claims := "{" + pyJSONString("jti") + ":" + pyJSONString(jti) +
		"," + pyJSONString("iat") + ":" + fmt.Sprintf("%d", int64(c.Clock())) +
		"," + pyJSONString("htm") + ":" + pyJSONString("POST") +
		"," + pyJSONString("htu") + ":" + pyJSONString(c.Origin+path)
	// Python includes the nonce claim whenever the record carries a
	// non-None nonce.
	if v, ok := rec.Get("nonce"); ok && v != nil {
		if s, ok := v.(string); ok {
			claims += "," + pyJSONString("nonce") + ":" + pyJSONString(s)
		}
	}
	if access != nil {
		sum := sha256.Sum256([]byte(*access))
		claims += "," + pyJSONString("ath") + ":" +
			pyJSONString(base64.RawURLEncoding.EncodeToString(sum[:]))
	}
	claims += "}"
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(claims))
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

// jwkJSONSorted is the public JWK with sorted keys (crv, kty, x, y),
// as PyJWT's sort_keys header encoding writes it.
func jwkJSONSorted(pub map[string]any) string {
	return "{" + pyJSONString("crv") + ":" + pyJSONString(pub["crv"].(string)) +
		"," + pyJSONString("kty") + ":" + pyJSONString(pub["kty"].(string)) +
		"," + pyJSONString("x") + ":" + pyJSONString(pub["x"].(string)) +
		"," + pyJSONString("y") + ":" + pyJSONString(pub["y"].(string)) + "}"
}

func jwkJSON(pub map[string]any) string {
	// Python public_jwk dict order: kty, crv, x, y.
	return "{" + pyJSONString("kty") + ":" + pyJSONString(pub["kty"].(string)) +
		"," + pyJSONString("crv") + ":" + pyJSONString(pub["crv"].(string)) +
		"," + pyJSONString("x") + ":" + pyJSONString(pub["x"].(string)) +
		"," + pyJSONString("y") + ":" + pyJSONString(pub["y"].(string)) + "}"
}

// Tokens ports agent_credentials.tokens: the exact grant shape is
// enforced (key set, origin, site, subject, DPoP type, heartbeat scope,
// 5-minute expiry window, token formats); on success the record becomes
// 'ready' with the grant installed and the one-time values dropped.
func (c *AgentCredentials) Tokens(rec *Record, value *Record) error {
	if kept, err := c.keepForeignGrant(rec, value); kept || err != nil {
		return err
	}
	expected := map[string]bool{
		"site": true, "site_id": true, "subject": true, "token_type": true,
		"access_token": true, "refresh_token": true, "expires_at": true, "scope": true,
	}
	if len(value.Keys()) != len(expected) {
		return fmt.Errorf("%w: token grant shape required", ErrCredentials)
	}
	for _, k := range value.Keys() {
		if !expected[k] {
			return fmt.Errorf("%w: token grant shape required", ErrCredentials)
		}
	}
	site, _ := value.Str("site")
	siteID, _ := value.Str("site_id")
	subject, _ := value.Str("subject")
	tokenType, _ := value.Str("token_type")
	access, _ := value.Str("access_token")
	refresh, _ := value.Str("refresh_token")
	expiresAt, okExp := value.Int("expires_at")
	scopeRaw, _ := value.Get("scope")
	scope, scopeOK := scopeRaw.([]any)
	nowMs := int64(c.Clock() * 1000)
	if site != c.Origin || siteID != c.SiteID || subject != c.Binding.OwnerID ||
		tokenType != "DPoP" || !scopeOK || len(scope) != 1 || scope[0] != "license:heartbeat" ||
		!okExp || !(nowMs < expiresAt && expiresAt <= nowMs+300000) ||
		!accessTokenPattern.MatchString(access) || !refreshTokenPattern.MatchString(refresh) {
		return fmt.Errorf("%w: token grant rejected", ErrCredentials)
	}
	rec.Set("phase", "ready")
	rec.Set("access", access)
	rec.Set("refresh", refresh)
	rec.Set("access_expires_at", expiresAt)
	rec.Pop("verifier")
	rec.Pop("state")
	rec.Pop("request_id")
	rec.Pop("recovery")
	// #26 F1 S3: ready and the cleared rotation record are one durable
	// write (contract §3.4, R2.2 rule 3c).
	rec.Pop("rot")
	return c.Write(rec)
}

// ErrStaleCredentialWrite: the record to write is older than the stored
// one (another write happened after it was read). Nothing is written.
var ErrStaleCredentialWrite = fmt.Errorf("%w: credential record older than the stored one", ErrCredentials)

// errLockHeld is the cause wrapped by Locked when another holder has the
// credential lock (the message is unchanged from the Python port).
var errLockHeld = errors.New("credential lock held")

// IsLockHeld reports whether err is Locked's lock-contention failure.
func IsLockHeld(err error) bool { return errors.Is(err, errLockHeld) }

// #26 F1 S3 agent rotation record (contract §3.1, R1.2 rule 2/3, R2.2).
// All values are agent seconds from Clock; none is ever recomputed from
// the current time after BeginRotation persisted it.
const (
	RotationDeadlineSeconds   = 90
	RotationMintBudget        = 3
	RotationWireBudget        = 6
	RotationWirePerAttempt    = 2
	RotationAttemptMaxSeconds = 15
	RotationEpsilonSeconds    = 1
	RotationMinAttemptSeconds = 2
)

// RotationOffsets are the fixed attempt offsets from started_at.
var RotationOffsets = [RotationMintBudget]int64{0, 20, 45}

// Rotation failure codes persisted in rot.failed (closed set).
const (
	RotationFailWindowClosed  = "window_closed"
	RotationFailInvalidGrant  = "invalid_grant"
	RotationFailRevoked       = "device_revoked"
	RotationFailBinding       = "binding_changed"
	RotationFailGrantRejected = "grant_rejected"
)

var rotationFailCodes = map[string]bool{
	RotationFailWindowClosed: true, RotationFailInvalidGrant: true, RotationFailRevoked: true,
	RotationFailBinding: true, RotationFailGrantRejected: true,
}

var rotationIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Rotation is the persisted rot record.
type Rotation struct {
	ID           string
	StartedAt    int64
	Deadline     int64
	MintAttempts int64
	WirePosts    int64
	NextAt       int64
	Failed       string
}

func (r *Rotation) record() *Record {
	out := NewRecord()
	out.Set("id", r.ID)
	out.Set("started_at", r.StartedAt)
	out.Set("deadline", r.Deadline)
	out.Set("mint_attempts", r.MintAttempts)
	out.Set("wire_posts", r.WirePosts)
	out.Set("next_at", r.NextAt)
	if r.Failed != "" {
		out.Set("failed", r.Failed)
	}
	return out
}

// RotationOf parses rec["rot"]. present is false when the record has no
// rotation record (a legacy rotating record stays explicitly uncovered).
func RotationOf(rec *Record) (rot *Rotation, present bool, err error) {
	v, ok := rec.Get("rot")
	if !ok {
		return nil, false, nil
	}
	bad := fmt.Errorf("%w: rotation record shape required", ErrCredentials)
	r, ok := v.(*Record)
	if !ok {
		return nil, true, bad
	}
	allowed := map[string]bool{"id": true, "started_at": true, "deadline": true,
		"mint_attempts": true, "wire_posts": true, "next_at": true, "failed": true}
	for _, k := range r.Keys() {
		if !allowed[k] {
			return nil, true, bad
		}
	}
	out := &Rotation{}
	var okID, ok1, ok2, ok3, ok4, ok5 bool
	out.ID, okID = r.Str("id")
	out.StartedAt, ok1 = r.Int("started_at")
	out.Deadline, ok2 = r.Int("deadline")
	out.MintAttempts, ok3 = r.Int("mint_attempts")
	out.WirePosts, ok4 = r.Int("wire_posts")
	out.NextAt, ok5 = r.Int("next_at")
	if !okID || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !rotationIDPattern.MatchString(out.ID) ||
		out.Deadline != out.StartedAt+RotationDeadlineSeconds ||
		out.MintAttempts < 0 || out.MintAttempts > RotationMintBudget ||
		out.WirePosts < 0 || out.WirePosts > RotationWireBudget ||
		out.NextAt < out.StartedAt || out.NextAt > out.Deadline {
		return nil, true, bad
	}
	if r.Has("failed") {
		f, ok := r.Str("failed")
		if !ok || !rotationFailCodes[f] {
			return nil, true, bad
		}
		out.Failed = f
	}
	return out, true, nil
}

// BeginRotation puts a fresh rotation record (random 32-byte id,
// base64url, never derived from nonce/jti/token/clock) and
// phase=rotating on rec. The caller persists both in ONE Write.
func (c *AgentCredentials) BeginRotation(rec *Record) (*Rotation, error) {
	id, err := c.tokenURLSafe(32)
	if err != nil {
		return nil, err
	}
	if !rotationIDPattern.MatchString(id) {
		return nil, fmt.Errorf("%w: rotation id generation failed", ErrCredentials)
	}
	now := int64(c.Clock())
	rot := &Rotation{ID: id, StartedAt: now, Deadline: now + RotationDeadlineSeconds, NextAt: now}
	rec.Set("phase", "rotating")
	rec.Set("rot", rot.record())
	return rot, nil
}

// CredentialView is contract port 1: a secret-free snapshot read under
// the credential lock.
type CredentialView struct {
	Phase            string
	RotPresent       bool
	RotFailed        string
	AccessValidUntil int64
	JKT              string
	// PendingGrant: a foreign-subject grant is kept (pending_grant.go)
	PendingGrant bool
}

// View returns the CredentialView of the persisted record.
func (c *AgentCredentials) View() (CredentialView, error) {
	var out CredentialView
	err := c.Locked(func() error {
		rec, err := c.Read()
		if err != nil {
			return err
		}
		out.Phase, _ = rec.Str("phase")
		rot, present, err := RotationOf(rec)
		if err != nil {
			return err
		}
		out.RotPresent = present
		if present {
			out.RotFailed = rot.Failed
		}
		out.AccessValidUntil, _ = rec.Int("access_expires_at")
		_, out.PendingGrant = PendingGrantOf(rec)
		pub, err := PublicJWK(rec)
		if err != nil {
			return err
		}
		thumb, err := identity.PublicThumbprint(pub)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		out.JKT = thumb
		return nil
	})
	return out, err
}
