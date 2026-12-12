package instanceweb

// seat_gateway_heal.go — seat gateway address: one source, checked and
// healed every pass (node 1.0.41, P0 2026-12-11).
//
// Seats provisioned on 1.0.35-1.0.40 got the PUBLIC node URL in the managed
// block of ~/.profile (gateway-env was given Settings.GatewayPublicURL) while
// ~/.claude/settings.json had the in-machine address; through the public URL
// the seat gets 403 on /v1/models and Desktop cannot read the models.
//
//   - seatGatewayBase is the single address every seat file gets
//     (gatewaybaseurl.SeatBase, the same function the Claude configurer uses
//     for settings.json).
//   - gatewayHealLoop asks the root worker (gateway-heal) for every active
//     account with a system user, every sharedWSEvery: a missing block is
//     written, a block with another address is rewritten with the key it
//     already holds; every gatewayProbeEvery (and right after a finding) the
//     worker also asks GET /v1/models with the seat own key.
//   - What the worker cannot fix alone the web fixes with its own writers
//     (at most once per gatewayWebHealEvery per seat): the block from the
//     stored key, settings.json through the Claude configurer.
//   - Every finding is logged, audited once per change (seat.gateway_drift /
//     seat.gateway_healed) and kept in kv_store (SeatGatewayHealthKey) for
//     seatGatewayHealthFresh, so usage.json carries it to the agent, which
//     reports it to the centre (cap seat_health). No key is logged or stored.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/gatewaybaseurl"
)

const (
	gatewayProbeEvery      = 15 * 60
	gatewayWebHealEvery    = 30 * 60
	seatGatewayHealthFresh = 24 * 3600
)

// SeatGatewayHealthKey is the kv_store key of a seat last gateway finding.
func SeatGatewayHealthKey(uid int64) string {
	return "seat_gateway_health:" + strconv.FormatInt(uid, 10)
}

// SeatGatewayHealth is the last gateway drift of one seat: Codes as found
// (runtimes.GatewayDrift*), Healed once a later pass found nothing, Status
// the /v1/models answer (0 = not asked), At when first seen.
type SeatGatewayHealth struct {
	Codes  []string `json:"codes"`
	Healed bool     `json:"healed"`
	Status int      `json:"status,omitempty"`
	At     int64    `json:"at"`
	// HealedAt: when a clean pass ended it (0 while not healed).
	HealedAt int64 `json:"healed_at,omitempty"`
}

// seatGatewayBase is the one gateway address written into a seat home
// ("" = unusable workspace gateway setting; nothing is written then).
func (a *App) seatGatewayBase() string {
	base, err := gatewaybaseurl.SeatBase(a.Settings.WorkspaceGatewayURL, a.Settings.GatewayPublicURL)
	if err != nil {
		return ""
	}
	return base
}

type gatewayHealRun func(ctx context.Context, userID int64, username, baseURL string, probe bool) (json.RawMessage, error)

type gatewayHealState struct {
	mu      sync.Mutex
	probed  map[int64]int64  // uid -> last probe (unix)
	webHeal map[int64]int64  // uid -> last web heal (unix)
	sig     map[int64]string // uid -> last audited finding
	errs    map[int64]string // uid -> last worker error logged
}

var gatewayHealStates sync.Map // *App -> *gatewayHealState

func (a *App) gatewayHealState() *gatewayHealState {
	v, _ := gatewayHealStates.LoadOrStore(a, &gatewayHealState{probed: map[int64]int64{}, webHeal: map[int64]int64{}, sig: map[int64]string{}, errs: map[int64]string{}})
	return v.(*gatewayHealState)
}

// gatewayHealLoop: 20 s after start, then every sharedWSEvery.
func (a *App) gatewayHealLoop(run gatewayHealRun) {
	time.Sleep(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		a.gatewayHealPass(ctx, run, func(s string) { a.logf("%s", s) })
		cancel()
		time.Sleep(sharedWSEvery * time.Second)
	}
}

// gatewayHealPass checks every active, unexpired account that has a system
// user (main-site seats and node-local SSH users alike).
func (a *App) gatewayHealPass(ctx context.Context, run gatewayHealRun, logf func(string)) {
	if a.seatGatewayBase() == "" {
		return
	}
	rows, err := usrRows(ctx, a.Store.DB, "SELECT id, username, expires_at FROM users WHERE status='active' ORDER BY id")
	if err != nil {
		logf("seat gateway check: " + err.Error())
		return
	}
	now := a.nowUnix()
	for _, r := range rows {
		if ctx.Err() != nil {
			return
		}
		if exp, _ := toInt64(r["expires_at"]); truthy(r["expires_at"]) && exp <= now {
			continue
		}
		username := pyStr(r["username"])
		if a.LookupHome != nil {
			if _, ok := a.LookupHome(a.Settings.SSHUserPrefix + username); !ok {
				continue
			}
		}
		a.gatewayHealSeat(ctx, run, usrInt(r["id"]), username, logf)
	}
	if err := a.WriteSeatGatewayReport(ctx); err != nil {
		logf("seat gateway report: " + err.Error())
	}
}

func (a *App) gatewayHealSeat(ctx context.Context, run gatewayHealRun, uid int64, username string, logf func(string)) {
	st, now, base := a.gatewayHealState(), a.nowUnix(), a.seatGatewayBase()
	st.mu.Lock()
	probe := now-st.probed[uid] >= gatewayProbeEvery || st.sig[uid] != ""
	st.mu.Unlock()
	raw, err := run(ctx, uid, username, base, probe)
	st.mu.Lock()
	lastErr := st.errs[uid]
	if err != nil {
		st.errs[uid] = err.Error()
	} else {
		delete(st.errs, uid)
	}
	st.mu.Unlock()
	if err != nil {
		// one log line per change, not one every pass
		if ctx.Err() == nil && lastErr != err.Error() {
			logf("seat gateway check " + username + ": " + err.Error())
		}
		return
	}
	var res struct {
		Present, Written, Probed bool
		Codes, Healed            []string
		ModelsStatus             int
	}
	if json.Unmarshal(raw, &res) != nil {
		return
	}
	st.mu.Lock()
	if res.Probed {
		st.probed[uid] = now
	}
	prevSig := st.sig[uid]
	st.mu.Unlock()
	if len(res.Codes) == 0 {
		if prevSig != "" || !a.seatGatewayHealthHealed(ctx, uid) {
			if !probe || res.Probed {
				// clean again (with a probe that answered): the drift is over
				a.seatGatewayHealthSet(ctx, uid, nil, 0, now)
				st.mu.Lock()
				st.sig[uid] = ""
				st.mu.Unlock()
				if prevSig != "" {
					logf("seat gateway " + username + ": healed (" + prevSig + ")")
					_ = a.audit(ctx, nil, "system", "seat.gateway_healed", username, prevSig)
				}
			}
		}
		return
	}
	sort.Strings(res.Codes)
	sig := strings.Join(res.Codes, ",")
	if res.ModelsStatus != 0 && res.ModelsStatus != 200 {
		sig += " models=" + strconv.Itoa(res.ModelsStatus)
	}
	healed := map[string]bool{}
	for _, c := range res.Healed {
		healed[c] = true
	}
	// what the worker could not fix alone: the web own writers
	needBlock, needSettings := false, false
	for _, c := range res.Codes {
		switch c {
		case "profile_block_missing", "profile_base_url":
			needBlock = needBlock || !healed[c]
		case "settings_base_url":
			needSettings = true
		case "models_not_200":
			needBlock, needSettings = true, true
		}
	}
	webNote := ""
	if needBlock || needSettings {
		st.mu.Lock()
		due := now-st.webHeal[uid] >= gatewayWebHealEvery
		if due {
			st.webHeal[uid] = now
		}
		st.mu.Unlock()
		if due {
			webNote = a.gatewayWebHeal(ctx, uid, username, needBlock, needSettings)
		}
	}
	a.seatGatewayHealthSet(ctx, uid, res.Codes, res.ModelsStatus, now)
	if sig != prevSig {
		st.mu.Lock()
		st.sig[uid] = sig
		st.mu.Unlock()
		detail := sig + "; fixed by worker: " + strings.Join(res.Healed, ",") + webNote
		logf("seat gateway " + username + ": drift " + detail)
		_ = a.audit(ctx, nil, "system", "seat.gateway_drift", username, detail)
	}
}

// gatewayWebHeal re-delivers the seat configuration with the web own
// writers: the ~/.profile block from the stored key (gateway-env) and
// settings.json through the Claude configurer. It returns a note for the
// audit line (never a key).
func (a *App) gatewayWebHeal(ctx context.Context, uid int64, username string, block, settings bool) string {
	note := ""
	host := a.usrHost()
	if block {
		secret := ""
		if k, err := usrRow(ctx, a.Store.DB, "SELECT secret_enc FROM gateway_keys WHERE user_id=?", uid); err == nil && k != nil && truthy(k["secret_enc"]) {
			secret, _ = a.Store.Decrypt(ideBlob(k["secret_enc"]))
		}
		switch {
		case secret == "":
			note += "; block: no stored key"
		case host.WriteGatewayEnv(ctx, username, secret) != nil:
			note += "; block: rewrite failed"
		default:
			note += "; block rewritten from the stored key"
		}
	}
	if settings {
		if err := host.ConfigureGateway(ctx, uid, username); err != nil {
			note += "; settings: rewrite failed"
		} else {
			note += "; settings rewritten"
		}
	}
	return note
}

// seatGatewayHealthSet stores the finding (codes nil: mark the stored one
// healed; it stays readable for seatGatewayHealthFresh).
func (a *App) seatGatewayHealthSet(ctx context.Context, uid int64, codes []string, status int, now int64) {
	prev, ok := a.seatGatewayHealth(ctx, uid, now)
	var h SeatGatewayHealth
	switch {
	case codes == nil && (!ok || prev.Healed):
		return
	case codes == nil:
		h = prev
		h.Healed, h.HealedAt = true, now
	default:
		h = SeatGatewayHealth{Codes: codes, Status: status, At: now}
		if ok && !prev.Healed {
			h.At = prev.At
		}
	}
	b, _ := json.Marshal(h)
	_ = a.Store.KVSet(ctx, SeatGatewayHealthKey(uid), string(b), now)
}

// seatGatewayHealth reads the stored finding (false: none or older than
// seatGatewayHealthFresh).
func (a *App) seatGatewayHealth(ctx context.Context, uid, now int64) (SeatGatewayHealth, bool) {
	var h SeatGatewayHealth
	v, ok, _ := a.Store.KVGet(ctx, SeatGatewayHealthKey(uid))
	if !ok || v == "" || json.Unmarshal([]byte(v), &h) != nil || len(h.Codes) == 0 || now-h.At > seatGatewayHealthFresh {
		return SeatGatewayHealth{}, false
	}
	return h, true
}

func (a *App) seatGatewayHealthHealed(ctx context.Context, uid int64) bool {
	h, ok := a.seatGatewayHealth(ctx, uid, a.nowUnix())
	return !ok || h.Healed
}

// seatGatewayReportName is the hand-off file the node agent reads (same
// directory as usage.json): the node-wide gateway findings for the centre.
const seatGatewayReportName = "seat-gateway.json"

// seatGatewayHealedReport: a healed finding is still reported this long, so
// the centre sees a drift that the node fixed within one pass.
const seatGatewayHealedReport = 3600

// WriteSeatGatewayReport writes seat-gateway.json:
//
//	{"schema_version":1,"generated_at":N,"codes":["seat_gw_profile_base_url",…]}
//
// codes: "seat_gw_<code>" for every finding not healed yet, "seat_gw_healed"
// when a seat was healed within seatGatewayHealedReport. The agent adds them
// to the seat health codes it reports (cap seat_iso_degraded; the centre
// takes any well-formed code and raises its seat-health alert). No seat
// name, address or key is written.
func (a *App) WriteSeatGatewayReport(ctx context.Context) error {
	if a.PlatformOrdersDir == "" {
		return nil
	}
	rows, err := usrRows(ctx, a.Store.DB, "SELECT id FROM users WHERE status='active' ORDER BY id")
	if err != nil {
		return err
	}
	now := a.nowUnix()
	set := map[string]bool{}
	for _, r := range rows {
		h, ok := a.seatGatewayHealth(ctx, usrInt(r["id"]), now)
		switch {
		case !ok:
		case !h.Healed:
			for _, c := range h.Codes {
				set["seat_gw_"+c] = true
			}
		case now-h.HealedAt <= seatGatewayHealedReport:
			set["seat_gw_healed"] = true
		}
	}
	codes := make([]string, 0, len(set))
	for c := range set {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	return writePrivateJSON(filepath.Join(a.PlatformOrdersDir, seatGatewayReportName),
		map[string]any{"schema_version": int64(1), "generated_at": now, "codes": codes})
}
