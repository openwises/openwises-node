package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/upstreamauth"
)

type ownerFakeFlows struct {
	state    string
	answered string
	callback string
	canceled bool
}

func (f *ownerFakeFlows) Methods() ([]upstreamauth.Method, error) { return nil, nil }
func (f *ownerFakeFlows) Prepare(owner, methodID string) (string, error) {
	if owner != ownerAPIOwner || (methodID != "native:claude" && methodID != "native:codex") {
		return "", &upstreamauth.AuthError{Msg: "bad"}
	}
	f.state = "waiting"
	return "flow1", nil
}
func (f *ownerFakeFlows) view() *upstreamauth.View {
	return &upstreamauth.View{ID: "flow1", State: f.state, URL: "https://claude.example/oauth?redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fcallback&state=s1"}
}
func (f *ownerFakeFlows) Advance(owner, id string, answer, apiKey *string) (*upstreamauth.View, error) {
	if answer != nil {
		f.answered = *answer
		if *answer == "good#s1" {
			f.state = "done"
		} else {
			f.state = "failed"
		}
	}
	return f.view(), nil
}
func (f *ownerFakeFlows) View(owner, id string) (*upstreamauth.View, error) { return f.view(), nil }
func (f *ownerFakeFlows) Poll(owner, id string) (*upstreamauth.View, error) { return f.view(), nil }
func (f *ownerFakeFlows) Callback(owner, id, value string) (*upstreamauth.View, error) {
	f.callback, f.state = value, "done"
	return f.view(), nil
}
func (f *ownerFakeFlows) Cancel(owner, id string) error { f.canceled = true; return nil }
func (f *ownerFakeFlows) Close() error                  { return nil }

func TestOwnerAPI(t *testing.T) {
	a := publicOffersApp(t)
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"lucy@example.com","plan":"max_5x"},{"agent":"codex","user":"bob@example.com","plan":"plus"}]`, nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	ff := &ownerFakeFlows{}
	gwaSetAuth(a, gwaAuth{start: func() error { return nil }, close: func() {}, flows: ff})
	key := filepath.Join(t.TempDir(), "owner-api.key")
	if err := os.WriteFile(key, []byte("0123456789abcdef0123456789abcdef0123456789a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := NewOwnerAPI(a, key, "1.0.15")
	call := func(method, path, auth, body string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:5555"
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	good := "0123456789abcdef0123456789abcdef0123456789a"
	if w := call("GET", "/owner/v1/upstream", "", ""); w.Code != 401 {
		t.Fatalf("no key: %d", w.Code)
	}
	if w := call("GET", "/owner/v1/upstream", "wrong-key-wrong-key-wrong-key-wrong", ""); w.Code != 401 {
		t.Fatalf("wrong key: %d", w.Code)
	}
	if w := call("GET", "/owner/v1/upstream", good, "", "X-Forwarded-For", "1.2.3.4"); w.Code != 403 {
		t.Fatalf("forwarded: %d", w.Code)
	}
	w := call("GET", "/owner/v1/upstream", good, "")
	var list struct {
		Accounts []ownerAccount `json:"accounts"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Accounts) != 2 ||
		list.Accounts[0].Family != "claude" || list.Accounts[0].Tier != "max_5x" || list.Accounts[0].Status != "ok" ||
		list.Accounts[1].Tier != "plus" || strings.Contains(w.Body.String(), "lucy@") || !strings.Contains(w.Body.String(), "lu***@example.com") {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	w = call("POST", "/owner/v1/upstream/auth/start", good, `{"family":"claude"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"flow":"flow1"`) || !strings.Contains(w.Body.String(), `"mode":"code"`) ||
		!strings.Contains(w.Body.String(), `"redirect":"http://localhost:1455/callback"`) {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/owner/v1/upstream/auth/finish", good, `{"flow":"flow1","code":"bad","state":"s1"}`); w.Code != 400 || ff.answered != "bad#s1" {
		t.Fatalf("bad code: %d %s %q", w.Code, w.Body, ff.answered)
	}
	ff.state = "waiting"
	if w := call("POST", "/owner/v1/upstream/auth/finish", good, `{"flow":"flow1","code":"good","state":"s1"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"family":"claude"`) {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/owner/v1/upstream/auth/finish", good, `{"flow":"flow1","code":"good"}`); w.Code != 404 {
		t.Fatalf("finished flow reused: %d", w.Code)
	}
	if w := call("POST", "/owner/v1/upstream/auth/start", good, `{"family":"other"}`); w.Code != 400 {
		t.Fatalf("bad family: %d", w.Code)
	}
	call("POST", "/owner/v1/upstream/auth/start", good, `{"family":"codex"}`)
	if w := call("POST", "/owner/v1/upstream/auth/cancel", good, `{"flow":"flow1"}`); w.Code != 200 || !ff.canceled {
		t.Fatalf("cancel: %d", w.Code)
	}
	// a group/world-readable key file is not used
	os.Chmod(key, 0o644)
	if w := call("GET", "/owner/v1/upstream", good, ""); w.Code != 401 {
		t.Fatalf("loose key file: %d", w.Code)
	}
}

func TestOwnerAPIRejectsRemotePeer(t *testing.T) {
	a := publicOffersApp(t)
	api := NewOwnerAPI(a, filepath.Join(t.TempDir(), "none"), "1.0.15")
	r := httptest.NewRequest("GET", "/owner/v1/upstream", nil)
	r.RemoteAddr = "203.0.113.9:4444"
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("remote peer: %d", w.Code)
	}
}
