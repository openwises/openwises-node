package instanceweb

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const ownerOpSecret = "abababababababababababababababababababababababababababababababab"

func ownerOpURL(iid string, exp int64, nonce string, body []byte) string {
	q := url.Values{"iid": {iid}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {marketOwnerSig(ownerOpSecret, iid, exp, nonce, body)}}
	return MarketOwnerPath + "?" + q.Encode()
}

func ownerOpApp(t *testing.T) *App {
	t.Helper()
	t.Setenv(ownerStubEnv, "1")
	a, _ := marketApp(t)
	for k, v := range map[string]string{kvNodeSSOSecret: ownerOpSecret, kvNodeSSOCenter: "https://center.test", kvNodeSSOInstance: "inst-a"} {
		if err := a.Store.KVSet(context.Background(), k, v, 1); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

var ownerOpNonce int

func ownerOp(t *testing.T, a *App, op string, args map[string]string) (int, map[string]any) {
	t.Helper()
	ownerOpNonce++
	body, _ := json.Marshal(map[string]any{"op": op, "args": args})
	nonce := strings.Repeat("0", 32-len(strconv.Itoa(ownerOpNonce))) + strconv.Itoa(ownerOpNonce)
	r := httptest.NewRequest("POST", ownerOpURL("inst-a", a.nowUnix()+60, nonce, body), strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// The centre-signed owner route refuses everything that is not a fresh,
// correctly signed, allowed operation for this node.
func TestMarketOwnerRefusals(t *testing.T) {
	a := ownerOpApp(t)
	now := a.nowUnix()
	post := func(path string, body []byte) int {
		r := httptest.NewRequest("POST", path, strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	body := []byte(`{"op":"status"}`)
	n1 := strings.Repeat("a1", 16)
	if c := post(ownerOpURL("inst-a", now+60, n1, body), body); c != 200 {
		t.Fatalf("good: %d", c)
	}
	cases := map[string][2]any{
		"replay":    {ownerOpURL("inst-a", now+60, n1, body), body},
		"swapped":   {ownerOpURL("inst-a", now+60, strings.Repeat("a2", 16), body), []byte(`{"op":"update.now"}`)},
		"badsig":    {strings.Replace(ownerOpURL("inst-a", now+60, strings.Repeat("a3", 16), body), "sig=", "sig=0", 1), body},
		"expired":   {ownerOpURL("inst-a", now-1, strings.Repeat("a4", 16), body), body},
		"toolong":   {ownerOpURL("inst-a", now+marketOwnerMaxTTL+60, strings.Repeat("a5", 16), body), body},
		"othernode": {ownerOpURL("inst-b", now+60, strings.Repeat("a6", 16), body), body},
	}
	for name, c := range cases {
		if code := post(c[0].(string), c[1].([]byte)); code != 403 {
			t.Fatalf("%s: %d", name, code)
		}
	}
	for i, b := range [][]byte{[]byte(`{"op":"user.delete"}`), []byte(`{"op":"status","extra":1}`), []byte(`not json`)} {
		if code := post(ownerOpURL("inst-a", now+60, strings.Repeat("b"+strconv.Itoa(i), 16), b), b); code != 400 {
			t.Fatalf("%s: %d", b, code)
		}
	}
	// the seat secret of the key links is not the owner secret
	q := url.Values{"iid": {"inst-a"}, "exp": {strconv.FormatInt(now+60, 10)}, "n": {strings.Repeat("c1", 16)}, "sig": {marketOwnerSig(marketSecret, "inst-a", now+60, strings.Repeat("c1", 16), body)}}
	if code := post(MarketOwnerPath+"?"+q.Encode(), body); code != 403 {
		t.Fatalf("seat secret accepted: %d", code)
	}
}

// Sign in an upstream account, list it, remove it (test stub provider:
// no real account is touched).
func TestMarketOwnerUpstream(t *testing.T) {
	a := ownerOpApp(t)
	code, out := ownerOp(t, a, "upstream.start", map[string]string{"family": "claude"})
	res, _ := out["result"].(map[string]any)
	if code != 200 || res["flow"] == nil || res["authorize_url"] == nil || res["mode"] != "code" {
		t.Fatalf("start: %d %v", code, out)
	}
	flow := res["flow"].(string)
	if code, out := ownerOp(t, a, "upstream.finish", map[string]string{"flow": flow, "code": "wrong"}); code != 400 || out["error"] != "invalid_code" || out["ok"] != false {
		t.Fatalf("wrong code: %d %v", code, out)
	}
	good := a.marketOwnerAPI().stub.code(flow, a.marketOwnerAPI().Now())
	code, out = ownerOp(t, a, "upstream.finish", map[string]string{"flow": flow, "code": good})
	res, _ = out["result"].(map[string]any)
	acct, _ := res["account"].(map[string]any)
	if code != 200 || acct["family"] != "claude" || acct["status"] != "ok" {
		t.Fatalf("finish: %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	for _, bad := range []string{"token", "secret", "cookie", "password"} {
		if strings.Contains(strings.ToLower(string(raw)), bad) {
			t.Fatalf("reply carries %q: %s", bad, raw)
		}
	}
	code, out = ownerOp(t, a, "status", nil)
	res, _ = out["result"].(map[string]any)
	if list, _ := res["accounts"].([]any); code != 200 || len(list) != 1 {
		t.Fatalf("status accounts: %d %v", code, out)
	}
	if code, out := ownerOp(t, a, "upstream.start", map[string]string{"family": "other"}); code != 400 || out["error"] != "invalid_family" {
		t.Fatalf("family: %d %v", code, out)
	}
	if code, _ := ownerOp(t, a, "upstream.remove", map[string]string{"ref": "nope"}); code != 404 {
		t.Fatalf("remove unknown: %d", code)
	}
	if code, out := ownerOp(t, a, "upstream.remove", map[string]string{"ref": acct["ref"].(string)}); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	_, out = ownerOp(t, a, "upstream.list", nil)
	res, _ = out["result"].(map[string]any)
	if list, _ := res["accounts"].([]any); len(list) != 0 {
		t.Fatalf("still listed: %v", out)
	}
}

// Pause and resume one main-site seat; the status lists it.
func TestMarketOwnerSeatPause(t *testing.T) {
	a := ownerOpApp(t)
	ctx := context.Background()
	seat := seatRefN("c")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seat, a.nowUnix()+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	paused := func() (bool, bool) {
		_, out := ownerOp(t, a, "status", nil)
		res, _ := out["result"].(map[string]any)
		for _, x := range res["seats"].([]any) {
			if m := x.(map[string]any); m["seat_ref"] == seat {
				return m["paused"] == true, m["owner_pause"] == true
			}
		}
		t.Fatalf("seat not listed: %v", out)
		return false, false
	}
	if p, _ := paused(); p {
		t.Fatal("paused at start")
	}
	if code, out := ownerOp(t, a, "seat.pause", map[string]string{"seat": seat}); code != 200 {
		t.Fatalf("pause: %d %v", code, out)
	}
	if p, own := paused(); !p || !own {
		t.Fatalf("not paused: %v %v", p, own)
	}
	if code, _ := ownerOp(t, a, "seat.pause", map[string]string{"seat": seat}); code != 200 {
		t.Fatalf("pause twice: %d", code)
	}
	if code, out := ownerOp(t, a, "seat.resume", map[string]string{"seat": seat}); code != 200 {
		t.Fatalf("resume: %d %v", code, out)
	}
	if p, _ := paused(); p {
		t.Fatal("still paused")
	}
	if code, _ := ownerOp(t, a, "seat.pause", map[string]string{"seat": seatRefN("f")}); code != 404 {
		t.Fatalf("unknown seat: %d", code)
	}
	if code, _ := ownerOp(t, a, "seat.pause", map[string]string{"seat": "1; DROP"}); code != 400 {
		t.Fatalf("bad seat: %d", code)
	}
	row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM audit_log WHERE actor=? AND action IN ('market.owner_pause','market.owner_resume')", marketOwnerActor)
	if n, _ := toInt64(row["n"]); err != nil || n != 2 {
		t.Fatalf("audit rows: %v %v", row, err)
	}
}

// Automatic update: settings are validated and saved; update now needs the
// host updater.
func TestMarketOwnerUpdate(t *testing.T) {
	a := ownerOpApp(t)
	if code, out := ownerOp(t, a, "update.now", nil); code != 409 || out["error"] != "update_unavailable" {
		t.Fatalf("no updater: %d %v", code, out)
	}
	if err := os.MkdirAll(a.updateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.updateDir(), "status.json"), []byte(`{"schema_version":1,"installed":true,"mode":"native","current":"1.0.40"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := ownerOp(t, a, "update.now", nil); code != 200 {
		t.Fatalf("update now: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(a.updateDir(), "check-now")); err != nil {
		t.Fatalf("check-now: %v", err)
	}
	for _, bad := range []map[string]string{{"window_start": "05:00", "window_end": "03:00"}, {"window_start": "3am", "window_end": "05:00"}, {"enabled": "yes"}} {
		if code, _ := ownerOp(t, a, "update.settings", bad); code != 400 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	code, out := ownerOp(t, a, "update.settings", map[string]string{"enabled": "0", "window_start": "01:30", "window_end": "02:30"})
	res, _ := out["result"].(map[string]any)
	au, _ := res["auto_update"].(map[string]any)
	if code != 200 || au["enabled"] != false || au["window_start"] != "01:30" || au["window_end"] != "02:30" || au["state"] != "ready" {
		t.Fatalf("settings: %d %v", code, out)
	}
	if s := a.updateSettings(); s.Enabled || s.WindowStart != "01:30" {
		t.Fatalf("not saved: %+v", s)
	}
	_, out = ownerOp(t, a, "status", nil)
	res, _ = out["result"].(map[string]any)
	if au, _ := res["auto_update"].(map[string]any); au["current"] != "1.0.40" || au["enabled"] != false {
		t.Fatalf("status: %v", out)
	}
}
