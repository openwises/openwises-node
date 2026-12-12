package instanceweb

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func wsURL(seat string, exp int64, nonce string, body []byte) string {
	q := url.Values{"seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {marketWorkspaceSig(marketSecret, seat, exp, nonce, body)}}
	return MarketWorkspacePath + "?" + q.Encode()
}

func TestMarketWorkspaceRelay(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("c")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	var calls []string
	old := wsHygieneRun
	t.Cleanup(func() { wsHygieneRun = old })
	wsHygieneRun = func(_ *App, _ context.Context, action string, id int64, username string, args json.RawMessage) (json.RawMessage, error) {
		calls = append(calls, action+"|"+username+"|"+string(args))
		return json.RawMessage(`{"state":"ok"}`), nil
	}
	post := func(path string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	body := []byte(`{"action":"ws-clean","args":{"confirm":true}}`)
	n1 := strings.Repeat("d1", 16)
	if w := post(wsURL(seat, now+60, n1, body), body); w.Code != 200 || len(calls) != 1 || !strings.HasPrefix(calls[0], "ws-clean|mk_") {
		t.Fatalf("good: %d %s %v", w.Code, w.Body, calls)
	}
	// replay, swapped body, bad sig, expired, unknown action, other seat
	other := []byte(`{"action":"ws-end","args":{"end":[{"pid":1,"start":1}]}}`)
	n2 := strings.Repeat("d2", 16)
	cases := map[string][2]any{
		"replay":  {wsURL(seat, now+60, n1, body), body},
		"swapped": {wsURL(seat, now+60, n2, body), other},
		"badsig":  {strings.Replace(wsURL(seat, now+60, strings.Repeat("d3", 16), body), "sig=", "sig=0", 1), body},
		"expired": {wsURL(seat, now-1, strings.Repeat("d4", 16), body), body},
		"toolong": {wsURL(seat, now+marketLinkMaxTTL+60, strings.Repeat("d5", 16), body), body},
		"noseat":  {wsURL(seatRefN("f"), now+60, strings.Repeat("d6", 16), body), body},
	}
	for name, c := range cases {
		if w := post(c[0].(string), c[1].([]byte)); w.Code < 400 {
			t.Fatalf("%s accepted: %d", name, w.Code)
		}
	}
	for _, b := range [][]byte{[]byte(`{"action":"ws-purge"}`), []byte(`{"action":"ws-attach"}`), []byte(`{"action":"ws-scan","seat":"x"}`)} {
		n := strings.Repeat("e"+strconv.Itoa(len(b)%10), 16)
		if w := post(wsURL(seat, now+60, n, b), b); w.Code != 400 {
			t.Fatalf("%s: %d", b, w.Code)
		}
	}
	if len(calls) != 1 {
		t.Fatalf("refused requests reached the worker: %v", calls)
	}
}
