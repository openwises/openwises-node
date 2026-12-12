package main

// Node reachability proof + visitor health for the centre's publish check
// (centre hub/probe.go fetches connectivity.InstanceProofPath over the node
// hostname). The retired Python pilot web registered both through
// register_instance_proof; the Go instance web serves them from the same
// connectivity cores when -instance-proof-agent-dir names the instance agent's
// state directory (config.json + credentials.json, owned by this account).
// Only the OpenWises paths are served (legacy paths removed 2026-11-13).

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

// nodeProofAccessGrace bridges the agent access-token refresh gap (the
// token lives 5 minutes and is refreshed a few minutes after it lapsed), so
// the centre proof check and chain-health check never see a 404 while the
// agent is running. A stopped agent still stops the proof after this window.
const nodeProofAccessGrace = 15 * time.Minute

type nodeProofHandler struct {
	next   http.Handler
	mu     sync.Mutex
	proof  *connectivity.InstanceProof
	health *connectivity.VisitorHealth
	// agentDir: re-read the agent's config.json when it changes (node
	// 1.0.20, owner rebind: the agent rewrites its binding, and a proof
	// built on the old binding no longer reads the switched credentials
	// record, so every centre proof check got 404 until a restart)
	agentDir string
	cfgStamp string
}

func configStamp(dir string) string {
	st, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
}

// watchAgentDir turns the reload on (main.go).
func (h *nodeProofHandler) watchAgentDir(dir string) *nodeProofHandler {
	h.agentDir, h.cfgStamp = dir, configStamp(dir)
	return h
}

// reloadLocked rebuilds the proof and health cores after the agent
// config changed (h.mu held). A config that does not load keeps the
// current cores.
func (h *nodeProofHandler) reloadLocked() {
	if h.agentDir == "" {
		return
	}
	stamp := configStamp(h.agentDir)
	if stamp == "" || stamp == h.cfgStamp {
		return
	}
	creds, err := loadNodeProofCredentials(h.agentDir)
	if err != nil {
		return
	}
	h.cfgStamp = stamp
	h.proof = &connectivity.InstanceProof{Credentials: creds, Enabled: true, AccessGrace: nodeProofAccessGrace, LockWait: 2 * time.Second}
	h.health = &connectivity.VisitorHealth{Credentials: creds, Enabled: true}
}

// loadNodeProofCredentials reads origin/site_id/binding from the agent's
// private config.json (other keys are the agent's business and ignored).
func loadNodeProofCredentials(dir string) (*connectivity.AgentCredentials, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fmt.Errorf("instance proof: absolute agent directory required")
	}
	f, err := connectivity.OpenPrivateFile(filepath.Join(dir, "config.json"), os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("instance proof: agent config: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, fmt.Errorf("instance proof: agent config unreadable")
	}
	parsed, err := connectivity.ParseOrderedJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("instance proof: agent config: %w", err)
	}
	config, ok := parsed.(*connectivity.Record)
	if !ok {
		return nil, fmt.Errorf("instance proof: agent config must be an object")
	}
	origin, _ := config.Str("origin")
	siteID, _ := config.Str("site_id")
	bindingValue, _ := config.Get("binding")
	binding, err := connectivity.BindingFromRecord(bindingValue)
	if err != nil {
		return nil, fmt.Errorf("instance proof: %w", err)
	}
	return connectivity.NewAgentCredentials(filepath.Join(dir, "credentials.json"), origin, siteID, binding, nil)
}

func newNodeProofHandler(next http.Handler, creds *connectivity.AgentCredentials) *nodeProofHandler {
	return &nodeProofHandler{next: next,
		proof:  &connectivity.InstanceProof{Credentials: creds, Enabled: true, AccessGrace: nodeProofAccessGrace, LockWait: 2 * time.Second},
		health: &connectivity.VisitorHealth{Credentials: creds, Enabled: true}}
}

func singleHeader(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ",")
}

func (h *nodeProofHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var out connectivity.ProofOutcome
	switch r.URL.Path {
	case connectivity.InstanceProofPath:
		cl := singleHeader(r, "Content-Length")
		if cl == "" && r.ContentLength > 0 {
			cl = fmt.Sprint(r.ContentLength)
		}
		te := strings.Join(r.TransferEncoding, ",")
		h.mu.Lock()
		h.reloadLocked()
		out = h.proof.Handle(connectivity.ProofRequest{Method: r.Method, Path: r.URL.Path, Host: r.Host,
			Cookie: singleHeader(r, "Cookie"), TransferEncoding: te, ContentLength: cl, QueryString: r.URL.RawQuery})
		h.mu.Unlock()
	case connectivity.VisitorHealthPath:
		cl := singleHeader(r, "Content-Length")
		if cl == "" && r.ContentLength > 0 {
			cl = fmt.Sprint(r.ContentLength)
		}
		h.mu.Lock()
		h.reloadLocked()
		out = h.health.Handle(connectivity.HealthRequest{Method: r.Method, Path: r.URL.Path, Host: r.Host,
			Cookie: singleHeader(r, "Cookie"), Authorization: singleHeader(r, "Authorization"), QueryString: r.URL.RawQuery,
			TransferEncoding: strings.Join(r.TransferEncoding, ","), ContentLength: cl, Origin: singleHeader(r, "Origin")})
		h.mu.Unlock()
	default:
		h.next.ServeHTTP(w, r)
		return
	}
	if out.Fallback {
		h.next.ServeHTTP(w, r)
		return
	}
	for k, v := range out.Headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(out.Status)
	if r.Method != http.MethodHead {
		io.WriteString(w, out.Body)
	}
}
