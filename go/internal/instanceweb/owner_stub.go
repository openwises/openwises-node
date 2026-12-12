package instanceweb

import (
	"fmt"
	"html"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ownerStub is a TEST-ONLY upstream provider for the owner API and page
// (1.0.17, coordinator 11-23): with OPENWISES_TEST_UPSTREAM_STUB=1 the
// connect → account → remove path runs end to end without a real Claude or
// Codex account. It never talks to the gateway; accounts live in memory
// and are gone on restart. Off by default; only the e2e harness sets it.
type ownerStub struct {
	mu       sync.Mutex
	flows    map[string]ownerStubFlow // flow id -> pending sign-in
	accounts map[string]ownerAccount  // ref -> account
	n        int
}

type ownerStubFlow struct {
	family, code string
	exp          time.Time
}

const ownerStubEnv = "OPENWISES_TEST_UPSTREAM_STUB"

func newOwnerStub() *ownerStub {
	if os.Getenv(ownerStubEnv) != "1" {
		return nil
	}
	return &ownerStub{flows: map[string]ownerStubFlow{}, accounts: map[string]ownerAccount{}}
}

func (s *ownerStub) list() []ownerAccount {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ownerAccount, 0, len(s.accounts))
	for _, a := range s.accounts {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Family+out[i].Ref < out[j].Family+out[j].Ref })
	return out
}

// start: a flow whose "provider page" is the node's own /owner/stub-authorize.
func (s *ownerStub) start(fam, port string, now time.Time) map[string]any {
	fid, code := "stubflow_"+ownerRandom()[:16], "STUB-"+strings.ToUpper(ownerRandom()[:8])
	s.mu.Lock()
	for k, f := range s.flows {
		if now.After(f.exp) {
			delete(s.flows, k)
		}
	}
	s.flows[fid] = ownerStubFlow{family: fam, code: code, exp: now.Add(10 * time.Minute)}
	s.mu.Unlock()
	return map[string]any{"flow": fid, "authorize_url": "http://127.0.0.1:" + port + "/owner/stub-authorize?flow=" + fid,
		"mode": "code", "redirect": "", "user_code": "", "expires_in": 600}
}

// code shows the sign-in code of a pending flow ("" = unknown or expired).
func (s *ownerStub) code(fid string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.flows[fid]; ok && !now.After(f.exp) {
		return f.code
	}
	return ""
}

// finish accepts the shown code (or a callback URL carrying it).
func (s *ownerStub) finish(fid, code string, now time.Time) (*ownerAccount, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[fid]
	if !ok || now.After(f.exp) {
		return nil, false
	}
	if i := strings.Index(code, "code="); i >= 0 {
		code = code[i+5:]
		if j := strings.IndexAny(code, "&#"); j >= 0 {
			code = code[:j]
		}
	}
	if strings.TrimSpace(code) != f.code {
		return nil, false
	}
	delete(s.flows, fid)
	s.n++
	a := ownerAccount{Ref: fmt.Sprintf("stub_%s_%d", f.family, s.n), Family: f.family, Tier: "test", Status: "ok",
		Hint: fmt.Sprintf("stub%d@example.invalid", s.n)}
	s.accounts[a.Ref] = a
	return &a, true
}

func (s *ownerStub) cancel(fid string) {
	s.mu.Lock()
	delete(s.flows, fid)
	s.mu.Unlock()
}

func (s *ownerStub) remove(ref string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[ref]; !ok {
		return false
	}
	delete(s.accounts, ref)
	return true
}

// authorizePage is the stub "provider" page: it shows the code to paste.
func (s *ownerStub) authorizePage(w http.ResponseWriter, r *http.Request, now time.Time) {
	code := s.code(r.URL.Query().Get("flow"), now)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if code == "" {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("<!doctype html><meta charset=utf-8><title>Test sign-in</title><p>This test sign-in has expired.</p>"))
		return
	}
	_, _ = w.Write([]byte(`<!doctype html><meta charset=utf-8><title>Test sign-in</title><h1>Test provider (not a real account)</h1><p>Sign-in code:</p><p><code id="stub-code">` + html.EscapeString(code) + `</code></p>`))
}
