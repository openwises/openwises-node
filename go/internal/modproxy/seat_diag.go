package modproxy

// Seat errors and IDE diagnostics for the main site (node 1.0.15). The
// latest seat error is also kept in kv_store (seat_error:<uid>, JSON, ""
// once a call goes through), so the instance web can put it in usage.json
// and the agent can report it. The OpenWises IDE extension posts its
// 一键诊断 result to DiagnosticsPath with the seat's own key; the latest one
// is kept (ide_diag:<uid>). Diagnostics are on by default; an opt_out post
// sets ide_diag_optout:<uid>=1 and the instance web then reports neither.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/aiaccess"
)

// DiagnosticsPath takes the IDE extension's reports (API key auth).
const DiagnosticsPath = "/__modproxy/diagnostics"

// KV keys (values encrypted like every kv_store value).
func SeatErrorKey(uid int64) string     { return "seat_error:" + itoa(uid) }
func IDEDiagKey(uid int64) string       { return "ide_diag:" + itoa(uid) }
func IDEDiagOptOutKey(uid int64) string { return "ide_diag_optout:" + itoa(uid) }

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

const seatErrorPersistEvery = 60 // seconds between writes of an unchanged class

// persistSeatError writes the error (nil: cleared) when it changed.
func (p *Proxy) persistSeatError(uid int64, e *SeatError) {
	if p.db == nil || p.cipher == nil || uid <= 0 {
		return
	}
	p.seatErr.mu.Lock()
	if p.seatErr.saved == nil {
		p.seatErr.saved = map[int64]SeatError{}
	}
	prev, had := p.seatErr.saved[uid]
	switch {
	case e == nil && !had:
		p.seatErr.mu.Unlock()
		return
	case e != nil && had && prev.Class == e.Class && prev.Status == e.Status && e.At-prev.At < seatErrorPersistEvery:
		p.seatErr.mu.Unlock()
		return
	}
	value := ""
	if e == nil {
		delete(p.seatErr.saved, uid)
	} else {
		p.seatErr.saved[uid] = *e
		b, _ := json.Marshal(e)
		value = string(b)
	}
	p.seatErr.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := (KV{DB: p.db, Cipher: p.cipher}).Set(ctx, SeatErrorKey(uid), value, p.Now().Unix()); err != nil && p.Logf != nil {
		p.Logf("modproxy: seat error not saved: %v", err)
	}
}

const diagMaxBody = 16 << 10

var diagKinds = map[string]bool{"diagnose": true, "seat_error": true, "opt_out": true, "opt_in": true}
var diagResults = map[string]bool{"ok": true, "failed": true, "warning": true}

type ideDiagReport struct {
	Kind       string `json:"kind"`
	AppVersion string `json:"app_version"`
	Result     string `json:"result"`
	Summary    string `json:"summary"`
	Code       string `json:"code"`
	Checks     []struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
		Code   string `json:"code"`
	} `json:"checks"`
}

func diagText(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 {
			return ' '
		}
		return r
	}, s))
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n])
	}
	return s
}

// diagSecretish drops text that looks like a credential.
func diagSecretish(s string) bool {
	l := strings.ToLower(s)
	for _, k := range []string{"token", "password", "secret", "sk-", "bearer ", "private key", "-----begin", "api_key", "apikey"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func (p *Proxy) diagnostics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	presented := presentedKey(r)
	uid, _, err := p.lookup(ctx, presented)
	if err == nil && uid == 0 {
		err = aiaccess.ErrAccessDenied
	}
	if err == nil {
		_, err = aiaccess.AssertCurrentKey(ctx, p.db, uid, presented, nil, false, p.decrypt, p.nowTS())
	}
	switch {
	case err == nil:
	case errors.Is(err, aiaccess.ErrUnavailable):
		writeJSON(w, 503, errorJSON("AI access verification is temporarily unavailable.", "service_unavailable"))
		return
	default:
		writeJSON(w, 401, errorJSON("Invalid API key.", "authentication_error"))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, diagMaxBody+1))
	var rep ideDiagReport
	if err != nil || len(raw) > diagMaxBody || json.Unmarshal(raw, &rep) != nil || !diagKinds[rep.Kind] ||
		(rep.Kind == "diagnose" || rep.Kind == "seat_error") && !diagResults[rep.Result] || len(rep.Checks) > 40 {
		writeJSON(w, 400, errorJSON("invalid report", "invalid_request_error"))
		return
	}
	kv := KV{DB: p.db, Cipher: p.cipher}
	now := p.Now().Unix()
	if p.cipher == nil {
		writeJSON(w, 503, errorJSON("diagnostics are unavailable", "service_unavailable"))
		return
	}
	switch rep.Kind {
	case "opt_out", "opt_in":
		v := ""
		if rep.Kind == "opt_out" {
			v = "1"
		}
		if err := kv.Set(ctx, IDEDiagOptOutKey(uid), v, now); err != nil {
			writeJSON(w, 503, errorJSON("diagnostics are unavailable", "service_unavailable"))
			return
		}
		writeJSON(w, 200, `{"ok":true}`)
		return
	}
	if v, ok, _ := kv.Get(ctx, IDEDiagOptOutKey(uid)); ok && v == "1" {
		writeJSON(w, 200, `{"ok":true,"stored":false}`) // switched off: nothing kept
		return
	}
	type check struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail,omitempty"`
		Code   string `json:"code,omitempty"`
	}
	out := struct {
		Kind       string  `json:"kind"`
		At         int64   `json:"at"`
		AppVersion string  `json:"app_version"`
		Result     string  `json:"result"`
		Summary    string  `json:"summary,omitempty"`
		Code       string  `json:"code,omitempty"`
		Checks     []check `json:"checks"`
	}{Kind: rep.Kind, At: now, AppVersion: diagText(rep.AppVersion, 40), Result: rep.Result, Code: diagText(rep.Code, 40), Checks: []check{}}
	if s := diagText(rep.Summary, 300); !diagSecretish(s) {
		out.Summary = s
	}
	for _, c := range rep.Checks {
		x := check{Name: diagText(c.Name, 60), OK: c.OK, Code: diagText(c.Code, 40)}
		if d := diagText(c.Detail, 300); !diagSecretish(d) {
			x.Detail = d
		}
		if x.Name != "" && !diagSecretish(x.Name) {
			out.Checks = append(out.Checks, x)
		}
	}
	b, _ := json.Marshal(out)
	if err := kv.Set(ctx, IDEDiagKey(uid), string(b), now); err != nil {
		writeJSON(w, 503, errorJSON("diagnostics are unavailable", "service_unavailable"))
		return
	}
	writeJSON(w, 200, `{"ok":true,"stored":true}`)
}
