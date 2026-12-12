package licensing

// Differential tests against golden fixtures exported from the Python
// implementation (see go/fixtures/generate_golden.py). Every case in the
// JSON files was produced by running the real Python functions, so a green
// run here means the Go port agrees with Python on every probed input.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"strconv"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type goldenFile struct {
	EffectiveEnd []struct {
		Name            string          `json:"name"`
		FirstActivation json.RawMessage `json:"first_activation"`
		PlanEnd         json.RawMessage `json:"plan_end"`
		ManualEnd       json.RawMessage `json:"manual_end"`
		Result          *int64          `json:"result"`
		Error           *string         `json:"error"`
	} `json:"effective_end"`
	ActivationTime []struct {
		Name     string          `json:"name"`
		Existing json.RawMessage `json:"existing"`
		Now      json.RawMessage `json:"now"`
		Result   *int64          `json:"result"`
		Error    *string         `json:"error"`
	} `json:"activation_time"`
	RequireOwner []struct {
		Name    string          `json:"name"`
		Binding Binding         `json:"binding"`
		Auth    json.RawMessage `json:"authenticated"`
		Result  *string         `json:"result"`
		Error   *string         `json:"error"`
	} `json:"require_owner"`
	Decide []struct {
		Name           string          `json:"name"`
		Action         string          `json:"action"`
		Binding        *Binding        `json:"binding"`
		Lease          *Lease          `json:"lease"`
		Now            int64           `json:"now"`
		Revision       int64           `json:"revision"`
		EntitlementEnd int64           `json:"entitlement_end"`
		Status         string          `json:"status"`
		Heartbeat      *HeartbeatState `json:"heartbeat"`
		Result         Decision        `json:"result"`
	} `json:"decide"`
	AcceptHeartbeat []struct {
		Name              string          `json:"name"`
		Binding           *Binding        `json:"binding"`
		Lease             *Lease          `json:"lease"`
		Now               int64           `json:"now"`
		ExpectedChallenge json.RawMessage `json:"expected_challenge"`
		Previous          *HeartbeatState `json:"previous"`
		Result            *HeartbeatState `json:"result"`
		Error             *string         `json:"error"`
	} `json:"accept_heartbeat"`
	ObserveTime []struct {
		Name    string          `json:"name"`
		Binding Binding         `json:"binding"`
		State   HeartbeatState  `json:"state"`
		Now     int64           `json:"now"`
		Result  *HeartbeatState `json:"result"`
		Error   *string         `json:"error"`
	} `json:"observe_time"`
	RemoteAction []struct {
		Name   string   `json:"name"`
		Action string   `json:"action"`
		Result Decision `json:"result"`
	} `json:"remote_action"`
	CanonicalOrigin []struct {
		Name   string  `json:"name"`
		Input  string  `json:"input"`
		Result *string `json:"result"`
		Error  *string `json:"error"`
	} `json:"canonical_origin"`
	Identifier []struct {
		Name   string          `json:"name"`
		Input  json.RawMessage `json:"input"`
		Result bool            `json:"result"`
	} `json:"identifier"`
	ReceiptVerify []struct {
		Name              string  `json:"name"`
		Token             string  `json:"token"`
		Binding           Binding `json:"binding"`
		ExpectedChallenge string  `json:"expected_challenge"`
		Now               int64   `json:"now"`
		Result            *Lease  `json:"result"`
		Error             *string `json:"error"`
	} `json:"receipt_verify"`
	ReceiptIssue struct {
		Kid              string         `json:"kid"`
		Issuer           string         `json:"issuer"`
		PrivateScalarHex string         `json:"private_scalar_hex"`
		Binding          Binding        `json:"binding"`
		Now              int64          `json:"now"`
		Revision         int64          `json:"revision"`
		EntitlementEnd   int64          `json:"entitlement_end"`
		Sequence         int64          `json:"sequence"`
		ChallengeID      string         `json:"challenge_id"`
		ReceiptID        string         `json:"receipt_id"`
		PythonHeader     map[string]any `json:"python_token_header"`
		ExpectedExp      int64          `json:"expected_exp"`
	} `json:"receipt_issue"`
}

func loadGolden(t *testing.T) goldenFile {
	t.Helper()
	path := filepath.Join("..", "..", "fixtures", "licensing", "licensing_golden.json")
	raw, err := legacybrand.ReadFixture(path)
	if err != nil {
		t.Fatalf("read golden fixtures: %v", err)
	}
	var g goldenFile
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("parse golden fixtures: %v", err)
	}
	return g
}

// pyInt converts a raw JSON value the way Python's json module plus
// policy.integer() would judge it: only a bare non-negative integer literal
// counts. ok=false means Python would reject the value as a timestamp.
func pyInt(raw json.RawMessage) (val int64, present bool, ok bool) {
	if raw == nil || string(raw) == "null" {
		return 0, false, true
	}
	s := string(raw)
	if !integerSyntax.MatchString(s) {
		return 0, true, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, true, false
	}
	return n, true, true
}

func pyIntPtr(raw json.RawMessage) (ptr *int64, valid bool) {
	v, present, ok := pyInt(raw)
	if !ok {
		return nil, false
	}
	if !present {
		return nil, true
	}
	return &v, true
}

func rawAny(raw json.RawMessage) any {
	if raw == nil {
		return nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	return v
}

func TestGoldenEffectiveEnd(t *testing.T) {
	g := loadGolden(t)
	if len(g.EffectiveEnd) == 0 {
		t.Fatal("no effective_end fixtures")
	}
	for _, c := range g.EffectiveEnd {
		t.Run(c.Name, func(t *testing.T) {
			first, ok1 := pyIntPtr(c.FirstActivation)
			plan, ok2 := pyIntPtr(c.PlanEnd)
			manual, ok3 := pyIntPtr(c.ManualEnd)
			if !ok1 || !ok2 || !ok3 {
				if c.Error == nil {
					t.Fatalf("fixture expects success but input is not a Python int")
				}
				return // Python raises before computing; error class asserted by fixture
			}
			got, err := EffectiveEnd(first, plan, manual)
			if c.Error != nil {
				if err == nil {
					t.Fatalf("want error %s, got %d", *c.Error, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != *c.Result {
				t.Fatalf("got %d want %d", got, *c.Result)
			}
		})
	}
}

func TestGoldenActivationTime(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.ActivationTime {
		t.Run(c.Name, func(t *testing.T) {
			existing, okE := pyIntPtr(c.Existing)
			now, present, okN := pyInt(c.Now)
			if !okE || !okN || !present {
				if c.Error == nil {
					t.Fatalf("fixture expects success but input is not a Python int")
				}
				return
			}
			got, err := ActivationTime(existing, now)
			if c.Error != nil {
				if err == nil {
					t.Fatalf("want error %s, got %d", *c.Error, got)
				}
				return
			}
			if err != nil || got != *c.Result {
				t.Fatalf("got %d err %v want %d", got, err, *c.Result)
			}
		})
	}
}

func TestGoldenRequireOwner(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.RequireOwner {
		t.Run(c.Name, func(t *testing.T) {
			err := c.Binding.RequireOwner(rawAny(c.Auth))
			if c.Error == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error %s, got nil", *c.Error)
			}
			if *c.Error == "PermissionError" && !errors.Is(err, ErrPermission) {
				t.Fatalf("want PermissionError analog, got %v", err)
			}
			if *c.Error == "ValueError" && errors.Is(err, ErrPermission) {
				t.Fatalf("want plain ValueError analog, got permission error %v", err)
			}
		})
	}
}

func TestGoldenDecide(t *testing.T) {
	g := loadGolden(t)
	if len(g.Decide) < 20 {
		t.Fatalf("decide fixtures suspiciously few: %d", len(g.Decide))
	}
	for _, c := range g.Decide {
		t.Run(c.Name, func(t *testing.T) {
			got := Decide(c.Action, c.Binding, c.Lease, c.Now, c.Revision,
				c.EntitlementEnd, c.Status, c.Heartbeat)
			if got != c.Result {
				t.Fatalf("got %+v want %+v", got, c.Result)
			}
		})
	}
}

func TestGoldenAcceptHeartbeat(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.AcceptHeartbeat {
		t.Run(c.Name, func(t *testing.T) {
			got, err := AcceptHeartbeat(c.Binding, c.Lease, c.Now,
				rawAny(c.ExpectedChallenge), c.Previous)
			if c.Error != nil {
				if err == nil {
					t.Fatalf("want error %s, got state %+v", *c.Error, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if *got != *c.Result {
				t.Fatalf("got %+v want %+v", *got, *c.Result)
			}
		})
	}
}

func TestGoldenObserveTime(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.ObserveTime {
		t.Run(c.Name, func(t *testing.T) {
			state := c.State
			got, err := ObserveTime(&state, &c.Binding, c.Now)
			if c.Error != nil {
				if err == nil {
					t.Fatalf("want error %s", *c.Error)
				}
				return
			}
			if err != nil || *got != *c.Result {
				t.Fatalf("got %+v err %v want %+v", got, err, *c.Result)
			}
		})
	}
}

func TestGoldenRemoteAction(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.RemoteAction {
		t.Run(c.Name, func(t *testing.T) {
			if got := RemoteAction(c.Action); got != c.Result {
				t.Fatalf("got %+v want %+v", got, c.Result)
			}
		})
	}
}

func TestGoldenCanonicalOrigin(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.CanonicalOrigin {
		t.Run(c.Name, func(t *testing.T) {
			got, err := CanonicalOrigin(c.Input)
			if c.Error != nil {
				if err == nil {
					t.Fatalf("want error %s, got %q", *c.Error, got)
				}
				return
			}
			if err != nil || got != *c.Result {
				t.Fatalf("got %q err %v want %q", got, err, *c.Result)
			}
		})
	}
}

func TestGoldenIdentifier(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.Identifier {
		t.Run(c.Name, func(t *testing.T) {
			s, isStr := rawAny(c.Input).(string)
			got := isStr && Identifier(s)
			if got != c.Result {
				t.Fatalf("input %s: got %v want %v", c.Input, got, c.Result)
			}
		})
	}
}

func goldenKey(t *testing.T, scalarHex string) *ecdsa.PrivateKey {
	t.Helper()
	d, ok := new(big.Int).SetString(scalarHex, 16)
	if !ok {
		t.Fatal("bad scalar hex")
	}
	priv := &ecdsa.PrivateKey{}
	priv.PublicKey.Curve = elliptic.P256()
	priv.D = d
	priv.PublicKey.X, priv.PublicKey.Y = elliptic.P256().ScalarBaseMult(d.Bytes())
	return priv
}

func TestGoldenReceiptVerify(t *testing.T) {
	g := loadGolden(t)
	priv := goldenKey(t, g.ReceiptIssue.PrivateScalarHex)
	trust, err := NewReceiptTrust(g.ReceiptIssue.Issuer,
		map[string]*ecdsa.PublicKey{g.ReceiptIssue.Kid: &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range g.ReceiptVerify {
		t.Run(c.Name, func(t *testing.T) {
			binding := c.Binding
			got, err := VerifyReceipt(c.Token, trust, &binding, c.ExpectedChallenge, c.Now)
			if c.Error != nil {
				if !errors.Is(err, ErrReceipt) {
					t.Fatalf("want ReceiptError, got lease %+v err %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if *got != *c.Result {
				t.Fatalf("got %+v want %+v", *got, *c.Result)
			}
		})
	}
}

func TestGoldenReceiptIssueInterop(t *testing.T) {
	g := loadGolden(t)
	spec := g.ReceiptIssue
	priv := goldenKey(t, spec.PrivateScalarHex)
	// The Python-issued token header must carry the pinned kid, or the
	// Python verifier could never accept its own receipts.
	if spec.PythonHeader["kid"] != spec.Kid || spec.PythonHeader["typ"] != LegacyReceiptType ||
		spec.PythonHeader["alg"] != "ES256" {
		t.Fatalf("python token header = %v", spec.PythonHeader)
	}
	token, err := IssueReceipt(priv, spec.Kid, spec.Issuer, &spec.Binding, spec.Now,
		spec.Revision, spec.EntitlementEnd, spec.Sequence, spec.ChallengeID, spec.ReceiptID)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	trust, err := NewReceiptTrust(spec.Issuer, map[string]*ecdsa.PublicKey{spec.Kid: &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := VerifyReceipt(token, trust, &spec.Binding, spec.ChallengeID, spec.Now)
	if err != nil {
		t.Fatalf("verify own token: %v", err)
	}
	// The Go-issued token must verify to the same lease as the Python one.
	var want *Lease
	for _, c := range g.ReceiptVerify {
		if c.Name == "valid" {
			want = c.Result
		}
	}
	if want == nil {
		t.Fatal("no valid receipt fixture")
	}
	if *lease != *want {
		t.Fatalf("go-issued lease %+v differs from python-issued %+v", *lease, *want)
	}
	if lease.ExpiresAt != spec.ExpectedExp {
		t.Fatalf("exp = %d want %d", lease.ExpiresAt, spec.ExpectedExp)
	}
}
