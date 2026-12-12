//go:build linux

package codexownership

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"openwises/platform/internal/gatewayplan"
	"openwises/platform/internal/launchershas"
	"openwises/platform/internal/nodeconnectivity"
	"reflect"
	"strings"

	"openwises/platform/internal/legacybrand"
)

// Compatibility constants: existing Python crypto.encrypt and codex_runtime
// marker domains. These are protocols, not new OpenWises branding.
const LegacyMarkerPurpose = legacybrand.CodexMarkerPurpose
const legacyMarkerAAD = "gateway-key"
const maxMarkerBytes = 65535

var (
	ErrMarkerKey     = errors.New("codexownership: existing service key must be 32 bytes")
	ErrMarkerInvalid = errors.New("codexownership: marker does not match current private files")
	ErrMarkerStorage = errors.New("codexownership: unsafe or invalid private runtime storage")
)

// ServiceMarkerCodec uses an EXISTING service master key supplied by trusted
// assembly. It never discovers, reads, creates or rotates a key. Its output is
// cryptographic file-binding evidence, never an entitlement or native proof.
// Python has no timestamp or maximum age: do not invent an expiration field.
type ServiceMarkerCodec struct{ aead cipher.AEAD }

func (*ServiceMarkerCodec) String() string     { return "ServiceMarkerCodec(redacted)" }
func (c *ServiceMarkerCodec) GoString() string { return c.String() }
func (*ServiceMarkerCodec) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"ServiceMarkerCodec"}`), nil
}
func NewServiceMarkerCodec(existingServiceKey []byte) (*ServiceMarkerCodec, error) {
	if len(existingServiceKey) != 32 {
		return nil, ErrMarkerKey
	}
	block, e := aes.NewCipher(existingServiceKey)
	if e != nil {
		return nil, ErrMarkerKey
	}
	aead, e := cipher.NewGCM(block)
	if e != nil {
		return nil, ErrMarkerKey
	}
	return &ServiceMarkerCodec{aead}, nil
}

// SealObserved produces the legacy service seal over a real private-file
// observation. Trusted assembly must ONLY call it after its native process,
// layers, effective config and account checks. This primitive does not claim
// those checks, activate a profile or write a marker; it grants no authority.
// Refresh the observation after native writes; it is an immutable snapshot.
func (c *ServiceMarkerCodec) SealObserved(o FileObservation) (string, error) {
	if c == nil || c.aead == nil || len(o.binding) == 0 {
		return "", ErrMarkerInvalid
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, e := io.ReadFull(rand.Reader, nonce); e != nil {
		return "", ErrMarkerInvalid
	}
	blob := c.aead.Seal(nonce, nonce, o.binding, []byte(legacyMarkerAAD))
	token := base64.URLEncoding.EncodeToString(blob)
	if len(token) > maxMarkerBytes {
		return "", ErrMarkerInvalid
	}
	return token, nil
}

// VerifyObserved is the production producer of the pre-existing opaque
// MarkerVerdict. Only authenticated decryption and exact current binding
// equality produce a verified value; no caller-supplied boolean is accepted.
// The verdict describes this observation only. It is not a reusable grant:
// consumers must re-observe/re-verify under their filesystem transaction lock.
func (c *ServiceMarkerCodec) VerifyObserved(o FileObservation) (MarkerVerdict, error) {
	if c == nil || c.aead == nil || len(o.binding) == 0 || len(o.marker) < 2 || len(o.marker) > maxMarkerBytes {
		return MarkerVerdict{}, ErrMarkerInvalid
	}
	blob, e := base64.URLEncoding.Strict().DecodeString(string(o.marker))
	if e != nil || len(blob) < c.aead.NonceSize()+c.aead.Overhead() {
		return MarkerVerdict{}, ErrMarkerInvalid
	}
	raw, e := c.aead.Open(nil, blob[:c.aead.NonceSize()], blob[c.aead.NonceSize():], []byte(legacyMarkerAAD))
	if e != nil {
		return MarkerVerdict{}, ErrMarkerInvalid
	}
	// Python compares decoded JSON objects, not their serialization order.
	got, ok := strictObject(raw)
	if !ok || len(got) != 8 {
		return MarkerVerdict{}, ErrMarkerInvalid
	}
	want, ok := strictObject(o.binding)
	if !ok {
		return MarkerVerdict{}, ErrMarkerInvalid
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			return MarkerVerdict{}, ErrMarkerInvalid
		}
		var a, b any
		da := json.NewDecoder(bytes.NewReader(g))
		da.UseNumber()
		db := json.NewDecoder(bytes.NewReader(w))
		db.UseNumber()
		if da.Decode(&a) != nil || db.Decode(&b) != nil {
			return MarkerVerdict{}, ErrMarkerInvalid
		}
		if !reflect.DeepEqual(a, b) && !(k == "portal_origin" && movedOrigin(a, b)) && !(k == "launcher_sha256" && shippedSwap(a, b)) && !(k == "surface_sha256" && o.altSurface != "" && a == o.altSurface) {
			return MarkerVerdict{}, ErrMarkerInvalid
		}
	}

	return MarkerVerdict{verified: true}, nil
}

// InspectFiles joins the real file observation, authenticated verification
// and existing pure ownership decision. It does not accept caller-supplied
// Facts/verified flags. No CLI, native, entitlement or activation is inferred.
func (c *ServiceMarkerCodec) InspectFiles(context FileContext) (gatewayplan.ExistingState, error) {
	o, e := ObservePrivateFiles(context)
	if e != nil {
		return gatewayplan.ExistingState{}, e
	}
	v := MarkerVerdict{}
	if o.facts.MarkerPresent {
		v, e = c.VerifyObserved(o)
		if e != nil {
			return gatewayplan.ExistingState{}, ErrManagedConfigurationChanged
		}
	}
	return Existing(o.facts, v)
}

// movedOrigin reports whether a marker sealed for portal origin old still
// belongs to this node after its one allowed hostname move (n<cc><hex> ->
// ows<hex>, same hex and zone, https, no port or path; owner 2026-11-13).
// Every other binding field must still match exactly; the next configure
// reseals the marker for the new origin.
func movedOrigin(old, cur any) bool {
	o, ok1 := old.(string)
	n, ok2 := cur.(string)
	if !ok1 || !ok2 {
		return false
	}
	ou, e1 := url.Parse(o)
	nu, e2 := url.Parse(n)
	if e1 != nil || e2 != nil || ou.Scheme != "https" || nu.Scheme != "https" || ou.Port() != "" || nu.Port() != "" ||
		strings.Trim(ou.Path, "/") != "" || strings.Trim(nu.Path, "/") != "" || ou.RawQuery != "" || nu.RawQuery != "" {
		return false
	}
	nh := nu.Hostname()
	i := strings.Index(nh, ".")
	return i > 0 && connectivity.HostnameMove(ou.Hostname(), nh, nh[i+1:])
}

// shippedSwap: the seat launcher was replaced by another launcher we shipped
// (sealed and current digests both ours). The marker still identifies our
// files; the next configure installs the pinned launcher and reseals.
// shippedLauncher is replaced by tests only.
var shippedLauncher = launchershas.Shipped

func shippedSwap(sealed, current any) bool {
	a, ok1 := sealed.(string)
	b, ok2 := current.(string)
	return ok1 && ok2 && shippedLauncher(a) && shippedLauncher(b)
}
