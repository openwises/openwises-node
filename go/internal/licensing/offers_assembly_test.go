package licensing_test

// #8 offers assembly: real hubroutes /instance/v1/offers handler over
// the real InstanceService (synthetic SQLite, synthetic keys). A report
// is accepted only with a valid DPoP-bound instance access token whose
// device holds the reported instance_id; it replaces the snapshot.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/licensing"
)

type offersHTTP struct {
	env *licensing.OffersEnv
	rt  *hubroutes.Runtime
}

func newOffersHTTP(t *testing.T) *offersHTTP {
	t.Helper()
	env := licensing.NewOffersEnv(t)
	db, err := env.DB()
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range instanceoffers.Schema {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service, Offers: true,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	return &offersHTTP{env: env, rt: rt}
}

func (h *offersHTTP) post(t *testing.T, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, instanceoffers.Path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.rt.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// auth returns the headers of an authenticated request on path.
func (h *offersHTTP) auth(t *testing.T, path string) map[string]string {
	access := h.env.Grant.AccessToken
	return map[string]string{"Authorization": "DPoP " + access, "DPoP": h.env.Proof(t, path, &access)}
}

func offer(id, seats, price int64) map[string]any {
	return map[string]any{"id": id, "plan_id": id, "name": "Plan", "name_zh": "套餐", "name_en": "Plan",
		"ai_category": "Claude · Codex", "seats": seats, "price_minor": price, "currency": "USD",
		"period": "month", "enabled": true}
}

func report(instance string, offers ...map[string]any) map[string]any {
	list := []any{}
	for _, o := range offers {
		list = append(list, o)
	}
	return map[string]any{"schema_version": 1, "instance_id": instance, "offers": list}
}

func (h *offersHTTP) stored(t *testing.T) (count int64, offers string, owner string, ok bool) {
	t.Helper()
	db, err := h.env.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.QueryRow(`SELECT offer_count,offers,owner_id FROM instance_public_offers WHERE instance_id='instance-A'`).Scan(&count, &offers, &owner)
	return count, offers, owner, err == nil
}

func TestOffersHTTPAcceptAndReplace(t *testing.T) {
	h := newOffersHTTP(t)
	code, out := h.post(t, report("instance-A", offer(1, 3, 6750), offer(2, 1, 2250)), h.auth(t, instanceoffers.Path))
	if code != 200 || out["accepted"] != true || out["count"] != float64(2) {
		t.Fatalf("report: %d %v", code, out)
	}
	n, raw, owner, ok := h.stored(t)
	if !ok || n != 2 || owner == "" {
		t.Fatalf("stored %v %d %q", ok, n, owner)
	}
	var got []instanceoffers.Offer
	if err := json.Unmarshal([]byte(raw), &got); err != nil || len(got) != 2 || got[1].PriceMinor != 2250 || got[1].Seats != 1 {
		t.Fatalf("stored offers %s", raw)
	}
	// The next report replaces the whole set.
	code, out = h.post(t, report("instance-A", offer(3, 2, 4500)), h.auth(t, instanceoffers.Path))
	if code != 200 || out["count"] != float64(1) {
		t.Fatalf("replace: %d %v", code, out)
	}
	if n, raw, _, _ := h.stored(t); n != 1 || !bytes.Contains([]byte(raw), []byte(`"id":3`)) || bytes.Contains([]byte(raw), []byte(`"id":1`)) {
		t.Fatalf("after replace %d %s", n, raw)
	}
	// An empty set clears it (plans switched to signed-in only).
	code, _ = h.post(t, report("instance-A"), h.auth(t, instanceoffers.Path))
	if n, raw, _, _ := h.stored(t); code != 200 || n != 0 || raw != "[]" {
		t.Fatalf("clear: %d %d %s", code, n, raw)
	}
}

func TestOffersHTTPRequiresInstanceToken(t *testing.T) {
	h := newOffersHTTP(t)
	body := report("instance-A", offer(1, 1, 100))
	access := h.env.Grant.AccessToken
	// No Authorization header.
	if code, out := h.post(t, body, map[string]string{"DPoP": h.env.Proof(t, instanceoffers.Path, &access)}); code != 401 || out["error"] != "invalid_token" {
		t.Fatalf("no token: %d %v", code, out)
	}
	// A token that was never issued.
	bogus := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if code, _ := h.post(t, body, map[string]string{"Authorization": "DPoP " + bogus, "DPoP": h.env.Proof(t, instanceoffers.Path, &bogus)}); code == 200 {
		t.Fatal("unknown token accepted")
	}
	// A proof for another endpoint (htu mismatch).
	if code, _ := h.post(t, body, h.auth(t, "/instance/v1/heartbeat")); code == 200 {
		t.Fatal("heartbeat proof accepted on offers")
	}
	// A proof not bound to this token (no ath).
	if code, _ := h.post(t, body, map[string]string{"Authorization": "DPoP " + access, "DPoP": h.env.Proof(t, instanceoffers.Path, nil)}); code == 200 {
		t.Fatal("unbound proof accepted")
	}
	// Another instance's id with this device's token.
	if code, out := h.post(t, report("instance-B", offer(1, 1, 100)), h.auth(t, instanceoffers.Path)); code != 403 || out["error"] != "binding_mismatch" {
		t.Fatalf("foreign instance: %d %v", code, out)
	}
	// Replay of a used proof.
	hdr := h.auth(t, instanceoffers.Path)
	if code, _ := h.post(t, body, hdr); code != 200 {
		t.Fatalf("valid: %d", code)
	}
	if code, _ := h.post(t, body, hdr); code == 200 {
		t.Fatal("replayed proof accepted")
	}
	if n, _, _, _ := h.stored(t); n != 1 {
		t.Fatalf("stored %d, want only the one valid report", n)
	}
}

func TestOffersHTTPValidationRefusesWholeReport(t *testing.T) {
	h := newOffersHTTP(t)
	bad := offer(2, 1, -1)
	hdr := h.auth(t, instanceoffers.Path)
	if code, out := h.post(t, report("instance-A", offer(1, 1, 100), bad), hdr); code != 400 || out["error"] != "invalid_request" {
		t.Fatalf("negative price: %d %v", code, out)
	}
	if _, _, _, ok := h.stored(t); ok {
		t.Fatal("invalid report stored")
	}
	// Shape refusals happen before the proof is spent.
	if code, _ := h.post(t, report("instance-A", offer(1, 1, 100)), hdr); code != 200 {
		t.Fatalf("valid after refusal: %d", code)
	}
}

func TestOffersHTTPDisabledIs404(t *testing.T) {
	h := newOffersHTTP(t)
	h.rt.Offers = false
	if code, _ := h.post(t, report("instance-A"), h.auth(t, instanceoffers.Path)); code != 404 {
		t.Fatalf("disabled: %d", code)
	}
}

// An offers report never counts as a heartbeat: last_issued_at (the
// online rule) and the receipt sequence stay untouched.
func TestOffersHTTPIsNotAHeartbeat(t *testing.T) {
	h := newOffersHTTP(t)
	db, err := h.env.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	read := func() (seq int64, issued any) {
		if err := db.QueryRow(`SELECT sequence,last_issued_at FROM instance_registrations WHERE instance_id='instance-A'`).Scan(&seq, &issued); err != nil {
			t.Fatal(err)
		}
		return
	}
	s0, i0 := read()
	if code, _ := h.post(t, report("instance-A", offer(1, 1, 100)), h.auth(t, instanceoffers.Path)); code != 200 {
		t.Fatal(code)
	}
	if s1, i1 := read(); s1 != s0 || i1 != i0 {
		t.Fatalf("heartbeat state moved: %d/%v -> %d/%v", s0, i0, s1, i1)
	}
}
