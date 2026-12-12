package modproxy

// Codex model support (node 1.0.39, Kris 12-11): ChatGPT-login Codex
// accounts refuse models OpenAI retired for them ("The 'gpt-6.1-sol' model is
// not supported when using Codex with a ChatGPT account."), while the node
// gateway's catalogue still lists them. modproxy sees every seat call, so it
// keeps the node's record of what the upstream accepts (kv
// codex_model_support, plain verdicts only), learns from real refusals, checks
// the ChatGPT-login models of the catalogue with a zero-token probe at most
// once a day, and serves seats a model list without the refused ones. The
// Codex launcher picks the seat's default from that list
// (codexmodels.DefaultModel); Desktop's model picker shows the same list.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"openwises/platform/internal/codexmodels"
)

// CodexSupportKey is the kv_store key of the record.
const CodexSupportKey = "codex_model_support"

// codexProbeEvery: at most one probe round per this many seconds.
const codexProbeEvery = 600

type codexSupport struct {
	mu      sync.Mutex
	s       codexmodels.Support
	loaded  bool
	probing bool
}

func (p *Proxy) codexRecord(ctx context.Context) codexmodels.Support {
	c := &p.codex
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded && p.db != nil && p.cipher != nil {
		c.loaded = true
		if v, ok, err := (KV{DB: p.db, Cipher: p.cipher}).Get(ctx, CodexSupportKey); err == nil && ok {
			_ = json.Unmarshal([]byte(v), &c.s)
		}
	}
	return codexmodels.Support{Models: copyObs(c.s.Models), ProbedAt: c.s.ProbedAt}
}

func copyObs(m map[string]codexmodels.Observation) map[string]codexmodels.Observation {
	out := make(map[string]codexmodels.Observation, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (p *Proxy) codexUpdate(f func(*codexmodels.Support)) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.codexRecord(ctx) // load once
	c := &p.codex
	c.mu.Lock()
	f(&c.s)
	b, _ := json.Marshal(c.s)
	c.mu.Unlock()
	if p.db == nil || p.cipher == nil {
		return
	}
	if err := (KV{DB: p.db, Cipher: p.cipher}).Set(ctx, CodexSupportKey, string(b), p.Now().Unix()); err != nil && p.Logf != nil {
		p.Logf("modproxy: codex model record not saved: %v", err)
	}
}

// codexRefused records a real call the upstream refused for a ChatGPT
// account and starts a probe of the rest of the catalogue.
func (p *Proxy) codexRefused(model, presented string) {
	now := p.Now().Unix()
	p.codexUpdate(func(s *codexmodels.Support) { s.Note(model, codexmodels.Unsupported, now) })
	p.codexProbe(presented, true)
}

// codexProbe checks every ChatGPT-login model of the seat's catalogue in the
// background (never twice at once, at most every codexProbeEvery unless a
// refusal was just seen). The probe is refused before any generation, so it
// costs no tokens; it goes straight to the node gateway with the seat's own
// key and is not metered or counted as a seat error.
func (p *Proxy) codexProbe(presented string, urgent bool) {
	if presented == "" || p.cfg.Upstream == "" {
		return
	}
	now := p.Now().Unix()
	c := &p.codex
	c.mu.Lock()
	if c.probing || (!urgent && now-c.s.ProbedAt < codexProbeEvery) || (urgent && now-c.s.ProbedAt < 30) {
		c.mu.Unlock()
		return
	}
	c.probing = true
	c.mu.Unlock()
	go func() {
		defer func() { c.mu.Lock(); c.probing = false; c.mu.Unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		status, body := p.codexUpstream(ctx, http.MethodGet, "/v1/models", presented, nil)
		if status != http.StatusOK {
			return
		}
		got := map[string]codexmodels.Verdict{}
		for _, id := range codexmodels.ListIDs(body) {
			if !codexmodels.IsChatGPT(id) {
				continue
			}
			st, b := p.codexUpstream(ctx, http.MethodPost, "/v1/responses", presented, codexmodels.ProbeBody(id))
			got[id] = codexmodels.ClassifyProbe(st, b)
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
		at := p.Now().Unix()
		p.codexUpdate(func(s *codexmodels.Support) {
			for id, v := range got {
				s.Note(id, v, at)
			}
			s.ProbedAt = at
		})
	}()
}

// codexUpstream is one small direct call to the node gateway (bounded body).
func (p *Proxy) codexUpstream(ctx context.Context, method, path, presented string, body []byte) (int, []byte) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.cfg.Upstream+path, rd)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Authorization", "Bearer "+presented)
	req.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b
}

// bufferWriter collects a small response (the model list) for rewriting.
type bufferWriter struct {
	h      http.Header
	status int
	buf    bytes.Buffer
}

func (b *bufferWriter) Header() http.Header { return b.h }
func (b *bufferWriter) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *bufferWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.buf.Write(p)
}

// forwardModelList relays GET /v1/models without the ChatGPT-login models
// the upstream refuses, and starts the daily probe when a verdict is stale.
// A compressed list (the gateway sends none today) is relayed unchanged.
func (p *Proxy) forwardModelList(w http.ResponseWriter, r *http.Request, ri reqInfo, body []byte, presented string) {
	bw := &bufferWriter{h: http.Header{}}
	p.forwardMetered(bw, r, ri, body, p.cfg.Upstream, "", nil, true, nil)
	body = bw.buf.Bytes()
	if bw.status == http.StatusOK && bw.h.Get("Content-Encoding") == "" {
		rec := p.codexRecord(r.Context())
		now := p.Now().Unix()
		if out, ok := codexmodels.FilterList(body, rec, now); ok {
			body = out
			if rec.NeedsProbe(codexmodels.ListIDs(bw.buf.Bytes()), now) {
				p.codexProbe(presented, false)
			}
		}
	}
	for k, v := range bw.h {
		w.Header()[k] = v
	}
	if bw.status == 0 {
		bw.status = http.StatusBadGateway
	}
	w.WriteHeader(bw.status)
	_, _ = w.Write(body)
}
