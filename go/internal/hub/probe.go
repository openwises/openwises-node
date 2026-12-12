package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// ProbeError ports instance_https_probe.ProbeError: every probe
// failure collapses to this single opaque error.
type ProbeError struct{}

func (e *ProbeError) Error() string { return "instance_https_proof_failed" }

func probeFailed() error { return &ProbeError{} }

// stringValue is v as a string ("" when it is not one).
func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

var zoneRe = regexp.MustCompile(`^[a-z0-9-]+\.[a-z]{2,63}$`)
var challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

// ResolvePublic ports instance_https_probe.resolve_public: bounded
// getent resolution under a root-owned, non-writable binary, keeping
// only globally routable addresses.
func ResolvePublic(hostname string, deadline time.Time) ([]string, error) {
	const path = "/usr/bin/getent"
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, probeFailed()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return nil, probeFailed()
	}
	remaining := time.Until(deadline)
	if remaining > time.Second {
		remaining = time.Second
	}
	if remaining <= 0 {
		return nil, probeFailed()
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "ahosts", hostname)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = nil
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.Len() > 65536 {
		return nil, probeFailed()
	}
	set := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return nil, probeFailed()
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			return nil, probeFailed()
		}
		canonical := ip.String()
		if !connectivity.ClassifyAddress(canonical).GlobalCandidate {
			return nil, probeFailed()
		}
		set[canonical] = true
	}
	if len(set) == 0 || len(set) > 32 {
		return nil, probeFailed()
	}
	addresses := make([]string, 0, len(set))
	for a := range set {
		addresses = append(addresses, a)
	}
	sort.Strings(addresses)
	return addresses, nil
}

// HTTPSProofTransport ports instance_https_probe.HTTPSProofTransport:
// a fixed-path, public-IP-pinned HTTPS probe with one absolute
// 3 second deadline across resolve, connect, handshake and read.
type HTTPSProofTransport struct {
	Zone     string
	Enabled  bool
	Resolver func(hostname string, deadline time.Time) ([]string, error)
	Dial     func(address string, timeout time.Duration) (net.Conn, error)
	// TLSConfig is a test seam; nil means the default verified config
	// (Python ssl.create_default_context).
	TLSConfig *tls.Config
}

func NewHTTPSProofTransport(zone string, enabled bool) (*HTTPSProofTransport, error) {
	t := &HTTPSProofTransport{
		Zone: zone, Enabled: enabled,
		Resolver: ResolvePublic,
		Dial: func(address string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("tcp", address, timeout)
		},
	}
	if enabled && !zoneRe.MatchString(zone) {
		return nil, errors.New("Explicit node DNS zone required")
	}
	return t, nil
}

// TimeoutSeconds implements the bounded-port contract.
func (t *HTTPSProofTransport) TimeoutSeconds() float64 { return 3 }

// Fetch ports HTTPSProofTransport.fetch: it returns the proof token
// string from the pinned instance endpoint.
func (t *HTTPSProofTransport) Fetch(hostname, rawQuery string) (any, error) {
	if !t.Enabled || !connectivity.ValidHostname(hostname, t.Zone) {
		return nil, probeFailed()
	}
	deadline := time.Now().Add(3 * time.Second)
	addresses, err := t.Resolver(hostname, deadline)
	if err != nil || len(addresses) == 0 || len(addresses) > 32 {
		return nil, probeFailed()
	}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || !connectivity.ClassifyAddress(ip.String()).GlobalCandidate {
			return nil, probeFailed()
		}
	}
	proof, _, err := t.fetchPath(hostname, addresses[0], connectivity.InstanceProofPath, rawQuery, deadline)
	return proof, err
}

// fetchPath is one pinned HTTPS request for path; status is the HTTP status
// when a response was read (0 otherwise).
func (t *HTTPSProofTransport) fetchPath(hostname, address, path, rawQuery string, deadline time.Time) (any, int, error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, 0, probeFailed()
	}
	rawConn, err := t.Dial(net.JoinHostPort(address, "443"), remaining)
	if err != nil {
		return nil, 0, probeFailed()
	}
	defer rawConn.Close()
	if err := rawConn.SetDeadline(deadline); err != nil {
		return nil, 0, probeFailed()
	}
	tlsCfg := t.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg = tlsCfg.Clone()
	}
	tlsCfg.ServerName = hostname
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		return nil, 0, probeFailed()
	}
	request := "GET " + path + "?" + rawQuery + " HTTP/1.1\r\nHost: " + hostname +
		"\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(request)); err != nil {
		return nil, 0, probeFailed()
	}
	var wire []byte
	buf := make([]byte, 4096)
	for {
		n, err := tlsConn.Read(buf)
		if n > 0 {
			wire = append(wire, buf[:n]...)
			if len(wire) > 16384 {
				return nil, 0, probeFailed()
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, 0, probeFailed()
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(wire)), &http.Request{Method: "GET"})
	if err != nil {
		return nil, 0, probeFailed()
	}
	contentType := resp.Header.Get("Content-Type")
	if i := strings.Index(contentType, ";"); i >= 0 {
		contentType = contentType[:i]
	}
	encoding := resp.Header.Get("Content-Encoding")
	if encoding == "" {
		encoding = "identity"
	}
	if resp.StatusCode != 200 || contentType != "application/json" || encoding != "identity" {
		return nil, resp.StatusCode, probeFailed()
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(data) > 8192 || time.Now().After(deadline) {
		return nil, 200, probeFailed()
	}
	value, err := parseUniqueJSONObject(data)
	if err != nil || len(value) != 1 {
		return nil, 200, probeFailed()
	}
	proof, ok := value["proof"]
	if !ok {
		return nil, 200, probeFailed()
	}
	return proof, 200, nil
}

// parseUniqueJSONObject decodes a JSON object rejecting duplicate keys
// (Python json.loads with a uniqueness object_pairs_hook).
func parseUniqueJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("object required")
	}
	out := map[string]any{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("string key required")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate key")
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[key] = v
	}
	return out, nil
}

// InstanceHTTPSVerifier ports instance_https_probe.InstanceHTTPSVerifier:
// the canonical instance-key check behind the registry proof port.
type InstanceHTTPSVerifier struct {
	Service   Service
	Zone      string
	Transport *HTTPSProofTransport
	Enabled   bool
}

func NewInstanceHTTPSVerifier(service Service, zone string, transport *HTTPSProofTransport, enabled bool) (*InstanceHTTPSVerifier, error) {
	if !zoneRe.MatchString(zone) {
		return nil, errors.New("First-level node zone required")
	}
	return &InstanceHTTPSVerifier{Service: service, Zone: zone, Transport: transport, Enabled: enabled}, nil
}

// TimeoutSeconds implements the bounded-port contract.
func (v *InstanceHTTPSVerifier) TimeoutSeconds() float64 { return 3 }

type probeIdentity struct {
	Binding        licensing.Binding
	Revision       int64
	EntitlementEnd int64
	Status         string
	DeviceID       string
	JKT            string
}

func (v *InstanceHTTPSVerifier) identityFor(row map[string]any) (*probeIdentity, error) {
	store := v.Service.Store()
	now := store.Now()
	instanceID, _ := row["instance_id"].(string)
	var ident *probeIdentity
	err := store.WithConn(func(c *identity.Conn) error {
		snapshot, err := v.Service.Snapshot(c, instanceID, now, false)
		if err != nil {
			return err
		}
		if snapshot.Binding.OwnerID != row["owner_id"] || snapshot.Binding.OrderID != row["order_id"] ||
			snapshot.Binding.LicenseID != row["license_id"] {
			return probeFailed()
		}
		registration, err := registrationRow(c, store, instanceID)
		if err != nil {
			return err
		}
		if registration == nil {
			return probeFailed()
		}
		device, err := store.DeviceRow(c, registration.Str("device_id"))
		if err != nil {
			return err
		}
		if device == nil {
			return probeFailed()
		}
		account, perr, err := store.LiveAccount(c, device, &identity.Proof{Thumbprint: device.Str("jkt")}, now)
		if err != nil {
			return err
		}
		if perr != nil || account == nil || account.Subject != snapshot.Binding.OwnerID {
			return probeFailed()
		}
		ident = &probeIdentity{
			Binding: snapshot.Binding, Revision: snapshot.Revision,
			EntitlementEnd: snapshot.EntitlementEnd, Status: snapshot.Status,
			DeviceID: device.Str("id"), JKT: device.Str("jkt"),
		}
		return nil
	})
	if err != nil {
		return nil, probeFailed()
	}
	return ident, nil
}

func decodeJWSPart(part string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(part)
		if err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("object required")
	}
	return obj, nil
}

func b64urlBytes(s string) ([]byte, error) {
	if raw, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func jwkPublicKey(jwk map[string]any) (*ecdsa.PublicKey, error) {
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		return nil, errors.New("EC P-256 key required")
	}
	xs, _ := jwk["x"].(string)
	ys, _ := jwk["y"].(string)
	xb, err := b64urlBytes(xs)
	if err != nil {
		return nil, err
	}
	yb, err := b64urlBytes(ys)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func jsonInt64(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

// Check ports InstanceHTTPSVerifier.check (the registry
// ProofVerifierPort). Every failure is the opaque ProbeError.
func (v *InstanceHTTPSVerifier) Check(row map[string]any, challenge string) (map[string]any, error) {
	return checkWithPrevious(row, challenge, v.Zone, v.check)
}

// checkWithPrevious covers the hostname move window: the centre already
// asks on the node's new ows name while the node's agent still answers on
// its previous name (both names route to the same tunnel). A proof signed
// with the same enrolled instance key for the previous name then counts
// for the move; the result names the current hostname.
func checkWithPrevious(row map[string]any, challenge, zone string, check func(map[string]any, string) (map[string]any, error)) (map[string]any, error) {
	out, err := check(row, challenge)
	if err == nil {
		return out, nil
	}
	host, _ := row["hostname"].(string)
	prev, _ := row["previous_hostname"].(string)
	if prev == "" || !connectivity.HostnameMove(prev, host, zone) {
		return out, err
	}
	alt := make(map[string]any, len(row))
	for k, val := range row {
		alt[k] = val
	}
	alt["hostname"] = prev
	viaPrev, perr := check(alt, challenge)
	if perr != nil {
		return out, err
	}
	viaPrev["hostname"] = host
	return viaPrev, nil
}

func (v *InstanceHTTPSVerifier) check(row map[string]any, challenge string) (map[string]any, error) {
	hostname, _ := row["hostname"].(string)
	generation, genOK := row["generation"].(int64)
	if !v.Enabled || !connectivity.ValidHostname(hostname, v.Zone) ||
		!challengeRe.MatchString(challenge) || !genOK || generation < 1 || generation >= 1000000000000000000 {
		return nil, probeFailed()
	}
	instanceID, _ := row["instance_id"].(string)
	fail := func() (map[string]any, error) { return nil, probeFailed() }
	before, err := v.identityFor(row)
	if err != nil {
		return fail()
	}
	rawQuery := "challenge=" + challenge + "&generation=" + strconv.FormatInt(generation, 10)
	tokenAny, err := v.Transport.Fetch(hostname, rawQuery)
	if err != nil {
		return fail()
	}
	token, isStr := tokenAny.(string)
	if !isStr || len(token) > 8192 || strings.Count(token, ".") != 2 {
		return fail()
	}
	parts := strings.Split(token, ".")
	header, err := decodeJWSPart(parts[0])
	if err != nil {
		return fail()
	}
	claims, err := decodeJWSPart(parts[1])
	if err != nil {
		return fail()
	}
	if len(header) != 3 || !connectivity.IsInstanceProofType(stringValue(header["typ"])) || header["alg"] != "ES256" {
		return fail()
	}
	jwk, isMap := header["jwk"].(map[string]any)
	if !isMap {
		return fail()
	}
	thumbprint, err := identity.PublicThumbprint(jwk)
	if err != nil || thumbprint != before.JKT {
		return fail()
	}
	store := v.Service.Store()
	expected := map[string]any{
		"iss": store.Origin, "site_id": store.SiteID, "sub": instanceID,
		"aud": hostname, "generation": json.Number(strconv.FormatInt(generation, 10)), "challenge": challenge,
	}
	if len(claims) != len(expected)+2 {
		return fail()
	}
	for k, want := range expected {
		got, present := claims[k]
		if !present {
			return fail()
		}
		if wantNum, isNum := want.(json.Number); isNum {
			gotNum, ok := jsonInt64(got)
			wantInt, _ := wantNum.Int64()
			if !ok || gotNum != wantInt {
				return fail()
			}
		} else if got != want {
			return fail()
		}
	}
	iat, okI := jsonInt64(claims["iat"])
	exp, okE := jsonInt64(claims["exp"])
	now := store.Now()
	if !okI || !okE || iat < now-15 || iat > now+2 || exp != iat+15 || exp <= now {
		return fail()
	}
	pubKey, err := jwkPublicKey(jwk)
	if err != nil {
		return fail()
	}
	sig, err := b64urlBytes(parts[2])
	if err != nil || len(sig) != 64 {
		return fail()
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	rVal := new(big.Int).SetBytes(sig[:32])
	sVal := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pubKey, digest[:], rVal, sVal) {
		return fail()
	}
	after, err := v.identityFor(row)
	if err != nil || *after != *before {
		return fail()
	}
	return map[string]any{
		"instance_id": instanceID, "hostname": hostname,
		"generation": generation, "challenge": challenge, "https_ok": true,
	}, nil
}
