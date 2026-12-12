package instanceweb

// market_owner.go — the sharer's back office through the centre (sharer
// back-office phase 1, 2026-12-11): OpenWises Desktop and the main site ask
// the centre, the centre checks that the signed-in account owns this node
// and calls
//
//	POST /market/owner?iid=&exp=&n=&sig=   body {"op":"...","args":{...}}
//
// sig = HMAC-SHA256(node admin sign-in secret, "owop1\n"+iid+"\n"+exp+"\n"+n+"\n"+sha256hex(body)).
// The secret is the one the centre already uses to sign the owner into the
// node admin (node_config.go), under its own prefix; the body cannot be
// swapped, the nonce is used up (market_nonces) and a request lives at most
// marketOwnerMaxTTL. No node-admin session, cookie or browser hop exists on
// this path. Only the fixed operations below run; every change is in the
// audit log (actor "centre-owner"). Upstream sign-ins reuse the owner API
// (owner_api.go): tokens go straight into the gateway store and only account
// metadata comes back.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MarketOwnerPath is the centre-signed owner operation route.
const MarketOwnerPath = "/market/owner"

const (
	marketOwnerMaxTTL  = 120
	marketOwnerMaxBody = 16 << 10
	marketOwnerActor   = "centre-owner"
	// ownerPauseReason marks a seat the owner paused from the centre.
	ownerPauseReason = "owner_pause"
)

// marketOwnerOps are the operations the centre may ask for.
var marketOwnerOps = map[string]bool{"status": true, "upstream.list": true, "upstream.start": true, "upstream.finish": true,
	"upstream.cancel": true, "upstream.remove": true, "seat.pause": true, "seat.resume": true, "update.now": true, "update.settings": true}

var marketOwnerAPIs sync.Map // *App -> *OwnerAPI

func init() {
	registerRoutes(route{methods("POST"), exact(MarketOwnerPath), (*App).handleMarketOwner})
}

func marketOwnerSig(secret, iid string, exp int64, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owop1\n" + iid + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// marketOwnerAPI is the owner API the upstream operations run on: the one
// the node serves on loopback, else a private one (no key file, no listener).
func (a *App) marketOwnerAPI() *OwnerAPI {
	if v, ok := marketOwnerAPIs.Load(a); ok {
		return v.(*OwnerAPI)
	}
	version := os.Getenv("OPENWISES_NODE_VERSION")
	v, _ := marketOwnerAPIs.LoadOrStore(a, &OwnerAPI{App: a, Version: version, Now: time.Now, flows: map[string]string{}, stub: newOwnerStub()})
	return v.(*OwnerAPI)
}

// ownerCall runs one owner API handler and returns its JSON answer.
func ownerCall(fn func(w http.ResponseWriter)) (int, map[string]any) {
	c := &captureWriter{h: http.Header{}}
	fn(c)
	out := map[string]any{}
	_ = json.Unmarshal(c.body, &out)
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.status, out
}

func (a *App) handleMarketOwner(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	q := r.URL.Query()
	deny := func(code int, reason string) (*response, error) {
		a.logf("instance: market owner refused reason=%s status=%d", reason, code)
		return deskReply(code, map[string]any{"ok": false, "error": reason}), nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, marketOwnerMaxBody+1))
	if err != nil || len(body) > marketOwnerMaxBody {
		return deny(http.StatusRequestEntityTooLarge, "body")
	}
	iid, nonce := q.Get("iid"), q.Get("n")
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	now := a.nowUnix()
	if err != nil || !marketNonceRe.MatchString(nonce) || exp <= now || exp > now+marketOwnerMaxTTL {
		return deny(http.StatusForbidden, "bad_link")
	}
	if !a.Store.DBExists() {
		return deny(http.StatusForbidden, "bad_sig")
	}
	_, instance, secret := a.nodeSSO(ctx)
	if secret == "" || iid == "" || iid != instance ||
		!hmac.Equal([]byte(marketOwnerSig(secret, iid, exp, nonce, body)), []byte(strings.ToLower(q.Get("sig")))) {
		return deny(http.StatusForbidden, "bad_sig")
	}
	var req struct {
		Op   string            `json:"op"`
		Args map[string]string `json:"args,omitempty"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || !marketOwnerOps[req.Op] {
		return deny(http.StatusBadRequest, "bad_op")
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", now); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", nonce, exp); err != nil {
		return deny(http.StatusForbidden, "used")
	}
	if req.Args == nil {
		req.Args = map[string]string{}
	}
	status, out, err := a.marketOwnerRun(ctx, r, req.Op, req.Args)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		code, _ := out["error"].(string)
		if code == "" {
			code = "failed"
		}
		reply := map[string]any{"ok": false, "error": code}
		if m, ok := out["message_zh"]; ok {
			reply["message"] = m
		}
		if m, ok := out["message_en"]; ok {
			reply["message_en"] = m
		}
		return deskReply(status, reply), nil
	}
	return deskReply(http.StatusOK, map[string]any{"ok": true, "result": out}), nil
}

// marketOwnerRun runs one allowed operation. A non-200 status carries
// {"error":code} (and the owner API's message when it has one).
func (a *App) marketOwnerRun(ctx context.Context, r *http.Request, op string, args map[string]string) (int, map[string]any, error) {
	bad := func(code string) (int, map[string]any, error) {
		return http.StatusBadRequest, map[string]any{"error": code}, nil
	}
	o := a.marketOwnerAPI()
	switch op {
	case "status":
		out, err := a.marketOwnerStatus(ctx, o)
		return http.StatusOK, out, err
	case "upstream.list":
		st, out := ownerCall(func(w http.ResponseWriter) { o.list(w, r) })
		return st, out, nil
	case "upstream.start":
		st, out := ownerCall(func(w http.ResponseWriter) { o.start(w, r, map[string]string{"family": args["family"]}) })
		return st, out, nil
	case "upstream.finish":
		st, out := ownerCall(func(w http.ResponseWriter) {
			o.finish(w, r, map[string]string{"flow": args["flow"], "code": args["code"], "state": args["state"], "callback": args["callback"]})
		})
		return st, out, nil
	case "upstream.cancel":
		st, out := ownerCall(func(w http.ResponseWriter) { o.cancel(w, r, map[string]string{"flow": args["flow"]}) })
		return st, out, nil
	case "upstream.remove":
		if args["ref"] == "" || len(args["ref"]) > 64 {
			return bad("bad_ref")
		}
		st, out := ownerCall(func(w http.ResponseWriter) { o.remove(w, r, args["ref"]) })
		return st, out, nil
	case "seat.pause", "seat.resume":
		return a.marketOwnerSeat(ctx, op == "seat.pause", args["seat"])
	case "update.now":
		var st updateStatus
		if !readSmallJSON(filepath.Join(a.updateDir(), "status.json"), &st) || !st.Installed {
			return http.StatusConflict, map[string]any{"error": "update_unavailable"}, nil
		}
		if err := writeFileAtomic(a.updateDir(), "check-now", []byte(time.Now().UTC().Format(time.RFC3339)+"\n")); err != nil {
			return 0, nil, err
		}
		if err := a.audit(ctx, nil, marketOwnerActor, "settings.auto_update", "check", "owner via centre"); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"started": true}, nil
	case "update.settings":
		set := a.updateSettings()
		if v := args["enabled"]; v == "1" || v == "0" {
			set.Enabled = v == "1"
		} else if v != "" {
			return bad("bad_enabled")
		}
		ws, we := strings.TrimSpace(args["window_start"]), strings.TrimSpace(args["window_end"])
		if ws != "" || we != "" {
			if !hhmmRe.MatchString(ws) || !hhmmRe.MatchString(we) || ws >= we {
				return bad("bad_window")
			}
			set.WindowStart, set.WindowEnd = ws, we
		}
		raw, _ := json.Marshal(set)
		if err := writeFileAtomic(a.updateDir(), "settings.json", append(raw, '\n')); err != nil {
			return 0, nil, err
		}
		detail := map[bool]string{true: "on", false: "off"}[set.Enabled] + " " + set.WindowStart + "-" + set.WindowEnd
		if err := a.audit(ctx, nil, marketOwnerActor, "settings.auto_update", detail, "owner via centre"); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"auto_update": a.marketOwnerAutoUpdate()}, nil
	}
	return bad("bad_op")
}

// marketOwnerAutoUpdate is the automatic update setting and state.
func (a *App) marketOwnerAutoUpdate() map[string]any {
	set := a.updateSettings()
	out := map[string]any{"enabled": set.Enabled, "window_start": set.WindowStart, "window_end": set.WindowEnd, "state": "unavailable"}
	var st updateStatus
	if !readSmallJSON(filepath.Join(a.updateDir(), "status.json"), &st) || st.SchemaVersion != 1 {
		return out
	}
	switch {
	case st.Mode == "container":
		out["state"] = "container"
	case st.Installed:
		out["state"] = "ready"
	}
	out["current"], out["running"] = st.Current, st.Running
	if c := st.Check; c != nil && c.At > 0 {
		out["check"] = map[string]any{"at": c.At, "result": c.Result, "latest": c.Latest}
	}
	if l := st.Last; l != nil && l.At > 0 {
		out["last"] = map[string]any{"at": l.At, "result": l.Result, "from": l.From, "to": l.To, "reason": l.Reason}
	}
	return out
}

// marketOwnerStatus is the live part of the owner's overview: version,
// automatic update, the AI accounts (masked hint only) and which main-site
// seats are paused.
func (a *App) marketOwnerStatus(ctx context.Context, o *OwnerAPI) (map[string]any, error) {
	out := map[string]any{"version": o.Version, "auto_update": a.marketOwnerAutoUpdate()}
	if acc, err := o.accounts(ctx, false); err == nil {
		out["accounts"] = acc
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	rows, err := a.Store.DB.QueryContext(ctx, "SELECT m.seat_ref,u.status,COALESCE(u.reason,'') FROM market_seats m JOIN users u ON u.id=m.user_id ORDER BY m.created_at DESC LIMIT 2000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seats := []map[string]any{}
	for rows.Next() {
		var ref, status, reason string
		if err := rows.Scan(&ref, &status, &reason); err != nil {
			return nil, err
		}
		seats = append(seats, map[string]any{"seat_ref": ref, "status": status, "paused": status == "suspended", "owner_pause": status == "suspended" && reason == ownerPauseReason})
	}
	out["seats"] = seats
	return out, rows.Err()
}

// marketOwnerSeat pauses (the key stops working, files and dates stay) or
// resumes one main-site seat of this node.
func (a *App) marketOwnerSeat(ctx context.Context, pause bool, seat string) (int, map[string]any, error) {
	if !platformRefRe.MatchString(seat) {
		return http.StatusBadRequest, map[string]any{"error": "bad_seat"}, nil
	}
	row, err := a.Store.Row(ctx, "SELECT user_id FROM market_seats WHERE seat_ref=?", seat)
	if err != nil {
		return 0, nil, err
	}
	if row == nil {
		return http.StatusNotFound, map[string]any{"error": "no_seat"}, nil
	}
	uid, _ := toInt64(row["user_id"])
	u, err := a.usrGetUser(ctx, a.Store.DB, uid)
	if err != nil {
		return 0, nil, err
	}
	if u == nil {
		return http.StatusNotFound, map[string]any{"error": "no_seat"}, nil
	}
	status := pyStr(u["status"])
	if pause {
		switch status {
		case "suspended":
			return http.StatusOK, map[string]any{"seat_ref": seat, "paused": true}, nil
		case "active":
		default:
			return http.StatusConflict, map[string]any{"error": "seat_inactive"}, nil
		}
		if err := a.usrSuspend(ctx, uid, ownerPauseReason, marketOwnerActor); err != nil {
			if usrActionErr(err) {
				return http.StatusConflict, map[string]any{"error": "pause_failed"}, nil
			}
			return 0, nil, err
		}
		_ = a.audit(ctx, nil, marketOwnerActor, "market.owner_pause", seat, "owner via centre")
		return http.StatusOK, map[string]any{"seat_ref": seat, "paused": true}, nil
	}
	switch status {
	case "active":
		return http.StatusOK, map[string]any{"seat_ref": seat, "paused": false}, nil
	case "suspended":
	default:
		return http.StatusConflict, map[string]any{"error": "seat_inactive"}, nil
	}
	if err := a.usrRestore(ctx, uid, marketOwnerActor); err != nil {
		if usrActionErr(err) {
			return http.StatusConflict, map[string]any{"error": "resume_failed"}, nil
		}
		return 0, nil, err
	}
	_ = a.audit(ctx, nil, marketOwnerActor, "market.owner_resume", seat, "owner via centre")
	return http.StatusOK, map[string]any{"seat_ref": seat, "paused": false}, nil
}
