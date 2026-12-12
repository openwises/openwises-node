// Package codexmodels decides which Codex models a node can actually serve
// and which one a seat's Codex starts with when the user chose none
// ("Node default" in Desktop). Node 1.0.39 (Kris 12-11): OpenAI retires
// models for ChatGPT-login (subscription) accounts over time, so a fixed
// default ("gpt-6.1-sol" on every seat of Hanoi) broke the first prompt of
// every Codex user with "The '<model>' model is not supported when using
// Codex with a ChatGPT account." No model name is hard-coded here: support is
// observed from the upstream's own answers (modproxy: passive on real calls,
// plus a zero-token probe) and the default is derived from the node gateway's
// own catalogue order.
//
// Account types: the gateway's "codex/" catalogue entries are its ChatGPT
// sign-in (subscription) accounts; API-key vendors appear under their own
// provider ids ("openai/…" and so on). Only ChatGPT-login answers carry the
// "not supported when using Codex with a ChatGPT account" refusal, so an
// API-key upstream never gets a model hidden or replaced.
//
// The package is pure: no I/O, no clock, no credentials.
package codexmodels

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ChatGPTUnsupportedText is the stable part of the upstream refusal for a
// model that ChatGPT-login Codex accounts may not use.
const ChatGPTUnsupportedText = "not supported when using Codex with a ChatGPT account"

// TTL (seconds): an observation older than this is stale and is probed
// again, so a model OpenAI enables again returns to the list within a day.
const TTL = 24 * 3600

// ChatGPTProvider is the gateway catalogue prefix of ChatGPT-login accounts.
const ChatGPTProvider = "codex/"

// Verdict is what one upstream answer says about a model.
type Verdict int

const (
	Unknown Verdict = iota
	Supported
	Unsupported
)

// IsChatGPTUnsupported reports whether an upstream error body is the
// ChatGPT-account refusal of the requested model.
func IsChatGPTUnsupported(body []byte) bool {
	return bytes.Contains(body, []byte(ChatGPTUnsupportedText))
}

// ProbeEffort is deliberately not a valid reasoning effort: the upstream
// checks the model before the parameters, so an accepted model answers
// "Invalid value" (400, no tokens) and a refused one answers the
// ChatGPT-account refusal (400, no tokens). Nothing is generated.
const ProbeEffort = "openwises-model-check"

// ProbeBody is the zero-token Responses request that checks one model.
func ProbeBody(model string) []byte {
	b, _ := json.Marshal(map[string]any{"model": model, "input": "ok", "instructions": "ok",
		"stream": true, "store": false, "reasoning": map[string]string{"effort": ProbeEffort}})
	return b
}

// ClassifyProbe reads the answer to ProbeBody. Only answers that clearly
// name the model's status count; anything else (gateway refusals, limits,
// outages) is Unknown and changes nothing.
func ClassifyProbe(status int, body []byte) Verdict {
	switch {
	case status >= 200 && status < 300:
		return Supported
	case status == 400 && IsChatGPTUnsupported(body):
		return Unsupported
	case status == 400 && bytes.Contains(body, []byte(ProbeEffort)) && bytes.Contains(body, []byte("invalid_request_error")):
		return Supported // the model passed; our invalid effort was refused
	}
	return Unknown
}

// Observation is the latest verdict on one model (bare id).
type Observation struct {
	OK bool  `json:"ok"`
	At int64 `json:"at"`
}

// Support is the node's record, stored as JSON (modproxy kv
// codex_model_support). Models are keyed by bare id.
type Support struct {
	Models   map[string]Observation `json:"models"`
	ProbedAt int64                  `json:"probed_at"`
}

// Bare strips the gateway catalogue prefix Desktop and the IDE send
// ("codex/<m>", "openai/<m>"); native Codex uses the bare name.
func Bare(id string) string {
	for _, p := range []string{ChatGPTProvider, "openai/"} {
		if len(id) > len(p) && strings.EqualFold(id[:len(p)], p) {
			return id[len(p):]
		}
	}
	return id
}

// Note records a verdict (Unknown changes nothing).
func (s *Support) Note(model string, v Verdict, now int64) {
	if v == Unknown || model == "" {
		return
	}
	if s.Models == nil {
		s.Models = map[string]Observation{}
	}
	s.Models[Bare(model)] = Observation{OK: v == Supported, At: now}
}

func (s Support) fresh(model string, now int64) (Observation, bool) {
	o, ok := s.Models[Bare(model)]
	return o, ok && now-o.At < TTL && o.At <= now+300
}

// Rejected: a fresh ChatGPT-account refusal of this model.
func (s Support) Rejected(model string, now int64) bool {
	o, ok := s.fresh(model, now)
	return ok && !o.OK
}

// Verified: a fresh observation that the upstream accepts this model.
func (s Support) Verified(model string, now int64) bool {
	o, ok := s.fresh(model, now)
	return ok && o.OK
}

// NeedsProbe: some ChatGPT-login model of the list has no fresh verdict.
func (s Support) NeedsProbe(ids []string, now int64) bool {
	for _, id := range ids {
		if IsChatGPT(id) {
			if _, ok := s.fresh(id, now); !ok {
				return true
			}
		}
	}
	return false
}

// IsChatGPT: a gateway catalogue id served by ChatGPT-login accounts.
func IsChatGPT(id string) bool {
	return len(id) > len(ChatGPTProvider) && strings.EqualFold(id[:len(ChatGPTProvider)], ChatGPTProvider)
}

// VerifiedField marks a list entry the upstream was seen to accept;
// RefusedField (top level) names the bare models removed from the list.
const (
	VerifiedField = "openwises_verified"
	RefusedField  = "openwises_refused"
)

// ListIDs returns the ids of an OpenAI-style model list ({"data":[{"id":…}]}).
func ListIDs(body []byte) []string {
	var v struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	ids := make([]string, 0, len(v.Data))
	for _, d := range v.Data {
		if d.ID != "" {
			ids = append(ids, d.ID)
		}
	}
	return ids
}

// FilterList drops the ChatGPT-login entries the upstream refuses and marks
// the ones it was seen to accept. Other providers' entries and every other
// field pass unchanged. ok is false when the body is not a model list (it is
// then relayed as is).
func FilterList(body []byte, s Support, now int64) (out []byte, ok bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body, false
	}
	raw, has := top["data"]
	if !has {
		return body, false
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return body, false
	}
	kept := make([]map[string]json.RawMessage, 0, len(entries))
	refused := []string{}
	changed := false
	for _, e := range entries {
		var id string
		_ = json.Unmarshal(e["id"], &id)
		if IsChatGPT(id) {
			if s.Rejected(id, now) {
				changed = true
				refused = append(refused, Bare(id))
				continue
			}
			if s.Verified(id, now) {
				e[VerifiedField] = json.RawMessage("true")
				changed = true
			}
		}
		kept = append(kept, e)
	}
	if !changed {
		return body, true
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return body, false
	}
	top["data"] = b
	if len(refused) > 0 {
		r, _ := json.Marshal(refused)
		top[RefusedField] = r
	}
	if out, err = json.Marshal(top); err != nil {
		return body, false
	}
	return out, true
}

// Entry is one model of the (already filtered) list a seat sees.
type Entry struct {
	ID       string `json:"id"`
	Verified bool   `json:"openwises_verified"`
}

// List is the seat's model list as modproxy serves it.
type List struct {
	Data    []Entry  `json:"data"`
	Refused []string `json:"openwises_refused"`
}

// ParseList reads the seat's model list.
func ParseList(body []byte) (List, bool) {
	var v List
	if json.Unmarshal(body, &v) != nil {
		return List{}, false
	}
	return v, true
}

// DefaultModel picks the model a seat's Codex starts with when the user
// chose none. configured is the seat profile's model (the node owner's
// choice); l is the seat's model list as modproxy serves it (refused
// ChatGPT-login models removed and named in Refused). It returns the bare
// model to pass as --model and true only when the configured model must be
// replaced:
//
//   - API-key upstream (no "codex/" entries): never replaced; the vendor
//     supports what it lists and the gateway enforces the plan.
//   - ChatGPT-login upstream: the configured model stays unless the upstream
//     refused it or the node does not list it at all; then the first
//     verified ChatGPT-login model in the gateway's own catalogue order is
//     used, else the first one not refused.
func DefaultModel(configured string, l List) (string, bool) {
	var chatgpt []Entry
	listed := false
	for _, e := range l.Data {
		if configured != "" && (strings.EqualFold(e.ID, configured) || strings.EqualFold(Bare(e.ID), Bare(configured))) {
			listed = true
		}
		if IsChatGPT(e.ID) {
			chatgpt = append(chatgpt, e)
		}
	}
	refused := false
	for _, m := range l.Refused {
		if configured != "" && strings.EqualFold(m, Bare(configured)) {
			refused = true
		}
	}
	if len(chatgpt) == 0 || (listed && !refused) {
		return "", false
	}
	for _, e := range chatgpt {
		if e.Verified {
			return Bare(e.ID), true
		}
	}
	return Bare(chatgpt[0].ID), true
}
