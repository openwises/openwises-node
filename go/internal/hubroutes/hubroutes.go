// Package hubroutes ports the instance hub HTTP route layer:
// instance_native_routes.py (InstanceNativeRoutes + the
// InstanceRuntime prefix composition), instance_onboarding_routes.py
// (OnboardingRoutes) and the HandoffRoutes wrapper from
// instance_authorization_handoff.py, with instance_owner_page.py's
// OwnerPages in owner.go. The composition is opt-in: production
// mounts it only around the portal fallback, exactly like Python's
// build_instance_runtime / build_live_runtime chain, and the
// production boundary whitelist is unchanged (identityedge).
package hubroutes

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"openwises/platform/internal/nodelocale"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeinstall"
	"openwises/platform/internal/seatcheckout"
)

// errRejected is the RequestRejected analog (a ValueError).
var errRejected = errors.New("request rejected")

func permissionDenied(err error) bool {
	return errors.Is(err, identity.ErrPermission) || errors.Is(err, licensing.ErrPermission)
}

// ---- Python-compatible JSON writing (json_response) ----

func pyJSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || (r >= 0x7f && r <= 0xffff):
				fmt.Fprintf(&b, `\u%04x`, r)
			case r > 0xffff:
				r -= 0x10000
				fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

type jpair struct {
	key string
	val any
}

func pyJSONValue(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		if t {
			return "true"
		}
		return "false"
	case string:
		return pyJSONString(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		if t == float64(int64(t)) && t < 9e15 && t > -9e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case json.Number:
		return t.String()
	case []string:
		parts := make([]string, len(t))
		for i, s := range t {
			parts[i] = pyJSONString(s)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = pyJSONValue(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case []jpair:
		parts := make([]string, len(t))
		for i, p := range t {
			parts[i] = pyJSONString(p.key) + ":" + pyJSONValue(p.val)
		}
		return "{" + strings.Join(parts, ",") + "}"
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = pyJSONString(k) + ":" + pyJSONValue(t[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		return pyJSONString(fmt.Sprint(t))
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any, extra http.Header) {
	data := []byte(pyJSONValue(payload))
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(data)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	for k, vs := range extra {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func errorBody(code string) []jpair { return []jpair{{"error", code}} }

// ---- strict JSON body parsing (strict_object + constants) ----

// parseStrictBody decodes a JSON document the way Python's
// json.loads(..., object_pairs_hook=strict_object,
// parse_constant=reject) does: duplicate keys and non-finite
// constants are rejected. Numbers become int64 or float64.
func parseStrictBody(raw []byte) (any, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	value, err := strictValue(dec)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errRejected
	}
	return value, nil
}

func strictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := ktok.(string)
				if _, dup := obj[key]; dup {
					return nil, errRejected
				}
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			var arr []any
			for dec.More() {
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			if arr == nil {
				arr = []any{}
			}
			return arr, nil
		}
		return nil, errRejected
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		f, err := t.Float64()
		if err != nil {
			return nil, err
		}
		return f, nil
	default:
		return tok, nil
	}
}

var contentLengthRe = regexp.MustCompile(`^[0-9]{1,8}$`)
var contentLength4Re = regexp.MustCompile(`^[0-9]{1,4}$`)

// effectiveContentLength renders the request's Content-Length the
// way WSGI's CONTENT_LENGTH environ presents it.
func effectiveContentLength(r *http.Request) string {
	if v := r.Header.Get("Content-Length"); v != "" {
		return v
	}
	if r.ContentLength >= 0 {
		return strconv.FormatInt(r.ContentLength, 10)
	}
	return ""
}

const (
	bodyOK = iota
	bodyLengthRequired
	bodyTooLarge
	bodyShort
)

// readBody enforces the routes' length discipline: the
// Content-Length must be a bare decimal matching the pattern, the
// size within (0, limit], and the body exactly that long. Error
// responses belong to the caller (the handoff route maps every
// failure to its own ValueError path).
func readBody(r *http.Request, pattern *regexp.Regexp, limit int) ([]byte, int) {
	length := effectiveContentLength(r)
	if !pattern.MatchString(length) {
		return nil, bodyLengthRequired
	}
	size, _ := strconv.Atoi(length)
	if size <= 0 || size > limit {
		return nil, bodyTooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(size)+1))
	if err != nil || len(raw) != size {
		return nil, bodyShort
	}
	return raw, bodyOK
}

func contentTypeIs(r *http.Request, want string) bool {
	ct := r.Header.Get("Content-Type")
	return strings.TrimSpace(strings.ToLower(strings.Split(ct, ";")[0])) == want
}

// Runtime is the composed route layer (InstanceRuntime +
// HandoffRoutes + OwnerPages) around a fallback handler.
type Runtime struct {
	Fallback http.Handler
	Enabled  bool

	Service             *licensing.InstanceService
	Registry            *connectivity.Registry
	RegisteredAuthority *hub.RegisteredAuthority
	Claims              *hub.Claims
	Recovery            *hub.InstanceRecovery
	Reports             *hub.NetworkReports
	Broker              *hub.TunnelBroker
	Handoff             *hub.Handoff
	// Offers enables POST /instance/v1/offers (#8 public seat plans;
	// the table lives in the accounts DB the Service store writes).
	Offers bool
	// OffersAfter runs after an accepted offers report, off the writer
	// transaction (centre 87: waiting hand-assigned seats activate).
	OffersAfter func(instanceID string)
	// Orders enables POST /instance/v1/orders (#39 phase B paid seat
	// order delivery; nil = 404). seat_orders lives in the same
	// accounts DB.
	Orders *seatcheckout.Channel
	// NodeConfig enables POST /instance/v1/node-config (marketplace
	// phase 2: owner-managed plans, usage rates and the admin sign-in
	// key for the node; nil = 404).
	NodeConfig *nodeconfig.Service
	// Install enables POST /instance/v1/install-config (one-command
	// node installer: single-use install code -> agent config; nil =
	// 404).
	Install *nodeinstall.Service

	// Peer is the trusted peer adapter (instance_live_entry's
	// trusted_peer). OwnerHandle extracts the owner session handle
	// (the openwises_session cookie value). Shell renders owner pages.
	Peer        func(*http.Request) (string, error)
	OwnerHandle func(*http.Request) string
	Shell       OwnerShell

	// Test seams of autoConfirm (nil = licensing ConfirmFor / approved).
	confirmFor func(owner, requestID string) (*identity.IssueResult, error)
	// reattachFor replaces Recovery.ReattachFor in tests (-16).
	reattachFor func(owner, requestID string) (*identity.IssueResult, error)
	finish      func(requestID, instanceID, owner string, result *identity.IssueResult, network bool) (bool, error)
}

func (rt *Runtime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	// -15s: public relay enrolment, release and install script.
	if rt.NodeConfig != nil && nodeconfig.IsRelayPublicPath(path) {
		rt.NodeConfig.RelayPublic(w, r)
		return
	}
	if path == hub.AuthorizationResultPath && rt.Handoff != nil {
		rt.handoffRoute(w, r)
		return
	}
	if rt.Enabled {
		switch {
		case strings.HasPrefix(path, "/instance/v1/"):
			rt.native(w, r)
			return
		case strings.HasPrefix(path, "/instances/v1/onboarding/"):
			if path == ownerAuthorizePath || path == ownerNetworkPath {
				rt.ownerPage(w, r)
				return
			}
			rt.onboarding(w, r)
			return
		}
	}
	rt.Fallback.ServeHTTP(w, r)
}

// ---- native routes (instance_native_routes.py) ----

var nativePaths = map[string]bool{
	"/instance/v1/metadata": true, licensing.EnrollPath: true,
	licensing.TokenPath: true, licensing.HeartbeatPath: true,
	"/instance/v1/network-report": true, "/instance/v1/connector": true,
	instanceoffers.Path: true, seatcheckout.OrdersPath: true,
	nodeconfig.Path:          true,
	nodeinstall.ExchangePath: true,
}

var dpopAuthRe = regexp.MustCompile(`^DPoP [A-Za-z0-9_-]{16,256}$`)

func (rt *Runtime) nativeError(w http.ResponseWriter, r *http.Request, err error) {
	var proofErr *identity.ProofError
	var pairingErr *identity.PairingError
	switch {
	case errors.As(err, &proofErr):
		extra := http.Header{}
		status := http.StatusBadRequest
		if strings.HasSuffix(r.URL.Path, "/heartbeat") {
			status = http.StatusUnauthorized
		}
		if proofErr.Code == "use_dpop_nonce" {
			if nonce, nerr := rt.Service.NonceFor(err); nerr == nil {
				extra.Set("DPoP-Nonce", nonce)
			}
		}
		writeJSON(w, status, errorBody(proofErr.Code), extra)
	case errors.As(err, &pairingErr):
		writeJSON(w, pairingErr.Status, errorBody(pairingErr.Code), nil)
	case permissionDenied(err):
		writeJSON(w, http.StatusForbidden, errorBody("access_denied"), nil)
	default:
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
	}
}

func (rt *Runtime) native(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !nativePaths[path] {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if !rt.Enabled {
		if path == "/instance/v1/metadata" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, []jpair{{"enabled", false}}, nil)
			return
		}
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == "/instance/v1/network-report" && rt.Reports == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == instanceoffers.Path && !rt.Offers {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == seatcheckout.OrdersPath && rt.Orders == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == nodeconfig.Path && rt.NodeConfig == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == nodeinstall.ExchangePath && rt.Install == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == "/instance/v1/connector" && rt.Broker == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	service := rt.Service
	if service == nil {
		writeJSON(w, http.StatusServiceUnavailable, errorBody("temporarily_unavailable"), nil)
		return
	}
	if path == "/instance/v1/metadata" {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"), nil)
			return
		}
		if err := service.Gate(); err != nil {
			rt.nativeError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, []jpair{
			{"enabled", true},
			{"site", service.Store.Origin},
			{"site_id", service.Store.SiteID},
			{"requires_owner_confirmation", true},
		}, nil)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"), nil)
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return
	}
	if !contentTypeIs(r, "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, errorBody("json_required"), nil)
		return
	}
	limit := 12288
	if path == nodeconfig.Path {
		// Usage and workspace reports of up to 200 main-site seats.
		limit = nodeconfig.MaxRequestBody
	}
	raw, outcome := readBody(r, contentLengthRe, limit)
	switch outcome {
	case bodyLengthRequired:
		writeJSON(w, http.StatusLengthRequired, errorBody("length_required"), nil)
		return
	case bodyTooLarge:
		writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("body_limit"), nil)
		return
	case bodyShort:
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return
	}
	parsed, err := parseStrictBody(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return
	}
	body, isObj := parsed.(map[string]any)
	if !isObj {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return
	}
	// Optional "tz" / "locale" (node agent 1.0.15+, nodelocale): taken
	// out before the exact-key checks, so old and new agents both pass.
	var hintTZ, hintLocale string
	if path == nodeinstall.ExchangePath || path == licensing.EnrollPath {
		hintTZ, hintLocale = popLocale(body)
	}
	if path == nodeinstall.ExchangePath {
		if rt.installExchange(w, r, body) {
			rt.recordLocale(strField(body, "instance_id"), hintTZ, hintLocale, nodelocale.SourceInstall)
		}
		return
	}
	proof := r.Header.Get("DPoP")
	if len(proof) == 0 || len(proof) > 8192 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return
	}
	peer, err := rt.Peer(r)
	if err != nil {
		rt.nativeError(w, r, err)
		return
	}
	var value any
	switch {
	case path == licensing.EnrollPath:
		if !keysAre(body, "instance_id", "parameters") {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
			return
		}
		instanceID, ok1 := body["instance_id"].(string)
		params, ok2 := body["parameters"].(map[string]any)
		if !ok1 || !ok2 {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
			return
		}
		result, err := service.Begin(instanceID, params, proof, peer)
		if err != nil {
			rt.nativeError(w, r, err)
			return
		}
		rt.recordLocale(instanceID, hintTZ, hintLocale, nodelocale.SourceEnroll)
		// -14b: confirmed at once when the owner's 「自动确认」 is on
		// (the agent then finds the result on its handoff poll).
		rt.autoConfirm(instanceID, result.RequestID)
		value = []jpair{{"request_id", result.RequestID}, {"expires_at", result.ExpiresAt}}
	case path == licensing.TokenPath:
		grant, _ := body["grant_type"].(string)
		if grant == "authorization_code" {
			if !keysAre(body, "grant_type", "code", "code_verifier", "client_id", "redirect_uri") {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			result, err := service.Exchange(strField(body, "code"), strField(body, "code_verifier"),
				strField(body, "client_id"), strField(body, "redirect_uri"), proof, peer)
			if err != nil {
				rt.nativeError(w, r, err)
				return
			}
			value = tokenPairs(result)
		} else if grant == "refresh_token" {
			// #26 F1 (R1.4): exactly the legacy 3-field form, or those
			// three plus a 43-char base64url string rotation_id.
			rotationID := ""
			if !keysAre(body, "grant_type", "refresh_token", "client_id") {
				raw, ok := body["rotation_id"].(string)
				if !keysAre(body, "grant_type", "refresh_token", "client_id", "rotation_id") ||
					!ok || !rotationIDRe.MatchString(raw) {
					writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
					return
				}
				rotationID = raw
			}
			result, err := service.RefreshOp(strField(body, "refresh_token"), strField(body, "client_id"), rotationID, proof, peer)
			if err != nil {
				rt.nativeError(w, r, err)
				return
			}
			value = tokenPairs(result)
		} else if grant == identity.SelfRecoveryGrantType {
			// #26 self-recovery: exactly these five fields; the proof's
			// ath binds instance_id/sequence/receipt_id (licensing.SelfRecover).
			if !keysAre(body, "grant_type", "client_id", "instance_id", "sequence", "receipt_id") {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			instanceID, ok1 := body["instance_id"].(string)
			clientID, ok2 := body["client_id"].(string)
			receiptID, ok3 := body["receipt_id"].(string)
			sequence, ok4 := body["sequence"].(int64)
			if !ok1 || !ok2 || !ok3 || !ok4 {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			result, err := service.SelfRecover(instanceID, clientID, sequence, receiptID, proof, peer)
			if err != nil {
				rt.nativeError(w, r, err)
				return
			}
			value = tokenPairs(result)
		} else if grant == identity.RotationResolveGrantType {
			// Crash-safe rotation resolve: exactly these five fields;
			// rotation_id and refresh_token may be "" (legacy rotation /
			// interrupted exchange). The proof ath binds all of them
			// (licensing.ResolveRotation).
			if !keysAre(body, "grant_type", "client_id", "instance_id", "rotation_id", "refresh_token") {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			instanceID, ok1 := body["instance_id"].(string)
			clientID, ok2 := body["client_id"].(string)
			rotationID, ok3 := body["rotation_id"].(string)
			refreshToken, ok4 := body["refresh_token"].(string)
			if !ok1 || !ok2 || !ok3 || !ok4 || (rotationID != "" && !rotationIDRe.MatchString(rotationID)) {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			result, err := service.ResolveRotation(instanceID, clientID, rotationID, refreshToken, proof, peer)
			if err != nil {
				rt.nativeError(w, r, err)
				return
			}
			value = tokenPairs(result)
		} else {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
			return
		}
	default:
		authorization := r.Header.Get("Authorization")
		if !dpopAuthRe.MatchString(authorization) {
			writeJSON(w, http.StatusUnauthorized, errorBody("invalid_token"), nil)
			return
		}
		accessToken := authorization[5:]
		var result map[string]any
		var err error
		switch path {
		case "/instance/v1/network-report":
			result, err = rt.Reports.Submit(body, accessToken, proof, peer)
		case "/instance/v1/connector":
			result, err = rt.Broker.Fetch(body, accessToken, proof, peer)
		case instanceoffers.Path:
			report, perr := instanceoffers.Parse(body)
			if perr != nil {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			err = service.AuthorizeInstanceReport(instanceoffers.Path, accessToken, proof, report.InstanceID, peer,
				func(c *identity.Conn, ownerID, deviceID string, now int64) error {
					return instanceoffers.Save(c, report, ownerID, deviceID, now)
				})
			if err == nil {
				value = []jpair{{"accepted", true}, {"count", int64(len(report.Offers))}}
				if rt.OffersAfter != nil {
					rt.OffersAfter(report.InstanceID)
				}
			}
		case seatcheckout.OrdersPath:
			req, perr := seatcheckout.ParseOrders(body)
			if perr != nil {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			var reply map[string]any
			queued := false
			err = service.AuthorizeInstanceReport(seatcheckout.OrdersPath, accessToken, proof, req.InstanceID, peer,
				func(c *identity.Conn, ownerID, deviceID string, now int64) error {
					var xerr error
					reply, queued, xerr = rt.Orders.Exchange(c, req, now)
					return xerr
				})
			if err == nil {
				value = reply
				// Buyer cancels queued Stripe calls: made after the
				// commit, never inside the writer transaction.
				if queued && rt.Orders.After != nil {
					rt.Orders.After()
				}
			}
		case nodeconfig.Path:
			req, perr := nodeconfig.Parse(body)
			if perr != nil {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
				return
			}
			var reply map[string]any
			err = service.AuthorizeInstanceReport(nodeconfig.Path, accessToken, proof, req.InstanceID, peer,
				func(c *identity.Conn, ownerID, deviceID string, now int64) error {
					var xerr error
					req.AuthOwner, req.AuthDevice = ownerID, deviceID
					reply, xerr = rt.NodeConfig.Exchange(c, req, now)
					return xerr
				})
			if err == nil {
				value = reply
			}
		default:
			hb, herr := service.Heartbeat(accessToken, proof, body, peer)
			if herr != nil {
				rt.nativeError(w, r, herr)
				return
			}
			value = []jpair{{"schema_version", int64(hb.SchemaVersion)}, {"receipt", hb.Receipt}}
		}
		if err != nil {
			rt.nativeError(w, r, err)
			return
		}
		if value == nil {
			value = result
		}
	}
	writeJSON(w, http.StatusOK, value, nil)
}

// tokenPairs projects identity.TokenResult in desktop_store
// tokens()' key order.
func tokenPairs(t *identity.TokenResult) []jpair {
	return []jpair{
		{"site", t.Site}, {"site_id", t.SiteID}, {"subject", t.Subject},
		{"token_type", t.TokenType}, {"access_token", t.AccessToken},
		{"refresh_token", t.RefreshToken}, {"expires_at", t.ExpiresAt},
		{"scope", t.Scope},
	}
}

// rotationIDRe is the #26 F1 opt-in rotation_id: 32 random bytes,
// unpadded base64url (43 characters).
var rotationIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func keysAre(body map[string]any, keys ...string) bool {
	if len(body) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := body[k]; !ok {
			return false
		}
	}
	return true
}

func strField(body map[string]any, key string) string {
	if s, ok := body[key].(string); ok {
		return s
	}
	return ""
}

// ---- onboarding routes (instance_onboarding_routes.py) ----

const onboardingPrefix = "/instances/v1/onboarding"

var onboardingPaths = map[string]bool{
	onboardingPrefix + "/metadata": true, onboardingPrefix + "/prepare": true,
	onboardingPrefix + "/claim": true, onboardingPrefix + "/preview": true,
	onboardingPrefix + "/confirm": true, onboardingPrefix + "/recover": true,
	onboardingPrefix + "/automatic": true,
}

func (rt *Runtime) onboardingError(w http.ResponseWriter, err error) {
	var pairingErr *identity.PairingError
	switch {
	case permissionDenied(err):
		writeJSON(w, http.StatusForbidden, errorBody("access_denied"), nil)
	case errors.As(err, &pairingErr):
		status := pairingErr.Status
		switch status {
		case 400, 401, 403, 404, 409, 429, 503:
		default:
			status = 400
		}
		writeJSON(w, status, errorBody("request_rejected"), nil)
	default:
		writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
	}
}

func (rt *Runtime) onboarding(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !onboardingPaths[path] {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if !rt.Enabled {
		if path == onboardingPrefix+"/metadata" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, []jpair{{"enabled", false}}, nil)
			return
		}
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == onboardingPrefix+"/claim" && rt.Claims == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == onboardingPrefix+"/recover" && rt.Recovery == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == onboardingPrefix+"/automatic" && rt.Reports == nil {
		writeJSON(w, http.StatusNotFound, errorBody("not_found"), nil)
		return
	}
	if path == onboardingPrefix+"/metadata" {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"), nil)
			return
		}
		writeJSON(w, http.StatusOK, []jpair{
			{"enabled", true},
			{"capabilities", []jpair{
				{"registration_preparation", true},
				{"automatic_publication", rt.Reports != nil},
				{"software_instance_claim", rt.Claims != nil},
			}},
		}, nil)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"), nil)
		return
	}
	if !contentTypeIs(r, "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, errorBody("json_required"), nil)
		return
	}
	raw, outcome := readBody(r, contentLengthRe, 4096)
	switch outcome {
	case bodyLengthRequired:
		writeJSON(w, http.StatusLengthRequired, errorBody("length_required"), nil)
		return
	case bodyTooLarge:
		writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("body_limit"), nil)
		return
	case bodyShort:
		writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
		return
	}
	parsed, err := parseStrictBody(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
		return
	}
	body, isObj := parsed.(map[string]any)
	origin := r.Header.Get("Origin")
	handle := rt.OwnerHandle(r)
	switch {
	case path == onboardingPrefix+"/automatic":
		enabled, isBool := body["enabled"].(bool)
		if !isObj || !keysAre(body, "instance_id", "csrf", "enabled") || !isBool {
			writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
			return
		}
		value, err := rt.Reports.Consent(handle, origin, strField(body, "csrf"), strField(body, "instance_id"), enabled)
		if err != nil {
			rt.onboardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, value, nil)
	case strings.HasSuffix(path, "/preview") || strings.HasSuffix(path, "/confirm") || strings.HasSuffix(path, "/recover"):
		if !isObj || !keysAre(body, "request_id", "csrf") {
			writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
			return
		}
		csrf, requestID := strField(body, "csrf"), strField(body, "request_id")
		if strings.HasSuffix(path, "/preview") {
			result, err := rt.Service.Preview(handle, origin, csrf, requestID)
			if err != nil {
				rt.onboardingError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, []jpair{
				{"instance_id", result.InstanceID}, {"order_id", result.OrderID},
				{"license_id", result.LicenseID}, {"entitlement_end", result.EntitlementEnd},
				{"request_id", result.RequestID}, {"expires_at", result.ExpiresAt},
			}, nil)
			return
		}
		var result *identity.IssueResult
		var err error
		if strings.HasSuffix(path, "/recover") {
			result, err = rt.Recovery.Confirm(handle, origin, csrf, requestID)
		} else {
			result, err = rt.Service.Confirm(handle, origin, csrf, requestID)
		}
		if err != nil {
			rt.onboardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, []jpair{
			{"code", result.Code}, {"device_id", result.DeviceID}, {"state", result.State},
		}, nil)
	case path == onboardingPrefix+"/claim":
		if !isObj || !keysAre(body, "instance_id", "order_id", "csrf") {
			writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
			return
		}
		snapshot, err := rt.Claims.Claim(handle, origin, strField(body, "csrf"), strField(body, "order_id"), strField(body, "instance_id"))
		if err != nil {
			rt.onboardingError(w, err)
			return
		}
		b := snapshot.Binding
		writeJSON(w, http.StatusOK, []jpair{
			{"state", "claimed"}, {"instance_id", b.InstanceID},
			{"order_id", b.OrderID}, {"license_id", b.LicenseID},
			{"revision", snapshot.Revision}, {"entitlement_end", snapshot.EntitlementEnd},
		}, nil)
	default: // prepare
		if !isObj || !validPrepare(body) {
			writeJSON(w, http.StatusBadRequest, errorBody("request_rejected"), nil)
			return
		}
		locals := []string{}
		for _, v := range body["local_addresses"].([]any) {
			locals = append(locals, v.(string))
		}
		var routerWAN, observed *string
		if v, ok := body["router_wan"].(string); ok {
			routerWAN = &v
		}
		if v, ok := body["observed_egress"].(string); ok {
			observed = &v
		}
		row, err := hub.PrepareRegisteredInstall(rt.RegisteredAuthority, rt.Registry, handle,
			origin, strField(body, "csrf"), strField(body, "instance_id"), locals,
			routerWAN, observed, body["consent"].(bool))
		if err != nil {
			rt.onboardingError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, []jpair{
			{"instance_id", row["instance_id"]}, {"hostname", row["hostname"]},
			{"generation", row["generation"]}, {"route", row["route"]}, {"state", row["state"]},
		}, nil)
	}
}

func validPrepare(body map[string]any) bool {
	required := []string{"instance_id", "local_addresses", "csrf", "consent"}
	for _, k := range required {
		if _, ok := body[k]; !ok {
			return false
		}
	}
	for k := range body {
		switch k {
		case "instance_id", "local_addresses", "csrf", "consent", "router_wan", "observed_egress":
		default:
			return false
		}
	}
	instanceID, ok := body["instance_id"].(string)
	if !ok || len(instanceID) == 0 || len(instanceID) > 200 {
		return false
	}
	if _, ok := body["consent"].(bool); !ok {
		return false
	}
	locals, ok := body["local_addresses"].([]any)
	if !ok || len(locals) > 16 {
		return false
	}
	for _, v := range locals {
		s, ok := v.(string)
		if !ok || len(s) == 0 || len(s) > 64 {
			return false
		}
	}
	for _, k := range []string{"router_wan", "observed_egress"} {
		if v, present := body[k]; present {
			s, ok := v.(string)
			if !ok || len(s) == 0 || len(s) > 64 {
				return false
			}
		}
	}
	_, csrfOK := body["csrf"].(string)
	return csrfOK
}

// ---- handoff route (HandoffRoutes) ----

func (rt *Runtime) handoffRoute(w http.ResponseWriter, r *http.Request) {
	service := rt.Service
	fail := func(err error) {
		var proofErr *identity.ProofError
		var pairingErr *identity.PairingError
		switch {
		case errors.As(err, &proofErr) && proofErr.Code == "use_dpop_nonce":
			extra := http.Header{}
			if nonce, nerr := service.NonceFor(err); nerr == nil {
				extra.Set("DPoP-Nonce", nonce)
			}
			writeJSON(w, http.StatusUnauthorized, errorBody("use_dpop_nonce"), extra)
		case errors.As(err, &pairingErr):
			writeJSON(w, pairingErr.Status, errorBody(pairingErr.Code), nil)
		case permissionDenied(err):
			writeJSON(w, http.StatusForbidden, errorBody("access_denied"), nil)
		case err != nil:
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		default:
			writeJSON(w, http.StatusServiceUnavailable, errorBody("temporarily_unavailable"), nil)
		}
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"), nil)
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" ||
		strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" ||
		!contentLength4Re.MatchString(effectiveContentLength(r)) {
		fail(errRejected)
		return
	}
	raw, outcome := readBody(r, contentLength4Re, 1024)
	if outcome != bodyOK {
		fail(errRejected)
		return
	}
	parsed, err := parseStrictBody(raw)
	if err != nil {
		fail(err)
		return
	}
	body, isObj := parsed.(map[string]any)
	if !isObj || !keysAre(body, "request_id") {
		fail(errRejected)
		return
	}
	proof := r.Header.Get("DPoP")
	if len(proof) == 0 || len(proof) > 8192 {
		fail(errRejected)
		return
	}
	peer, err := rt.Peer(r)
	if err != nil {
		fail(err)
		return
	}
	requestID, _ := body["request_id"].(string)
	result, err := rt.Handoff.Poll(requestID, proof, peer)
	if err != nil {
		fail(err)
		return
	}
	pairs := []jpair{{"status", result["status"]}}
	if result["status"] == "approved" {
		pairs = append(pairs, jpair{"code", result["code"]}, jpair{"state", result["state"]})
	}
	writeJSON(w, http.StatusOK, pairs, nil)
}

// installExchange serves POST /instance/v1/install-config. The
// installer has no credentials yet: the single-use code is the
// authorization (nodeinstall); the reverse proxy peer rule still holds.
func (rt *Runtime) installExchange(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
	if _, err := rt.Peer(r); err != nil {
		rt.nativeError(w, r, err)
		return false
	}
	q, perr := nodeinstall.ParseExchangeRequest(body)
	if perr != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"), nil)
		return false
	}
	cfg, err := rt.Install.ExchangeInstall(q)
	if me, ok := err.(*nodeinstall.MachineError); ok {
		// -16: the owner's node is on this machine; the code stays valid
		// and the owner answers 「接回原节点？」 in the user centre.
		writeJSON(w, http.StatusConflict, []jpair{{"error", me.Code()}, {"node_no", me.NodeNo}, {"reattach_offer", true}}, nil)
		return false
	}
	if err != nil {
		status := http.StatusForbidden
		if nodeinstall.CodeOf(err) == "unavailable" {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, errorBody(nodeinstall.CodeOf(err)), nil)
		return false
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(cfg)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(cfg)
	return true
}

// popLocale removes the optional "tz" / "locale" keys from body and
// returns them validated ("" = absent or invalid: ignored, never refused).
func popLocale(body map[string]any) (tz, locale string) {
	if v, ok := body["tz"]; ok {
		tz = nodelocale.CleanTimezone(v)
		delete(body, "tz")
	}
	if v, ok := body["locale"]; ok {
		locale = nodelocale.CleanLocale(v)
		delete(body, "locale")
	}
	return tz, locale
}

// recordLocale stores a node's time zone hint (best effort: a failure
// never fails the node's request).
func (rt *Runtime) recordLocale(instanceID, tz, locale, source string) {
	if tz == "" || instanceID == "" || rt.Service == nil || rt.Service.Store == nil {
		return
	}
	store := rt.Service.Store
	if err := store.WithConn(func(c *identity.Conn) error {
		return nodelocale.RecordLocaleHint(func(q string, args ...any) error { _, e := c.Exec(q, args...); return e }, instanceID, tz, locale, source, store.Now())
	}); err != nil {
		log.Printf("hubroutes: locale hint not stored")
	}
}
