package instanceweb

// market_hygiene.go — 「清理重复文件」 relay (decision (a)):
// OpenWises Desktop asks the centre; the centre maps the signed-in account
// to one of its seats on this node and calls
//
//	POST /market/workspace?seat=&exp=&n=&sig=   body {"action":..., "args":{...}}
//
// sig = HMAC-SHA256(seat secret, "v1\n"+seat+"\nws\n"+exp+"\n"+n+"\n"+sha256hex(body)):
// the node trusts only the centre's per-seat secret, the body cannot be
// swapped, the nonce is used up (market_nonces) and the link lives at most
// marketLinkMaxTTL. The root worker then resolves the account from the seat
// itself, so a seat can only reach its own account's folder.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// MarketWorkspacePath is the centre-signed hygiene route.
const MarketWorkspacePath = "/market/workspace"

const marketActWorkspace = "ws"

// marketWorkspaceActions are the worker actions the centre may relay.
var marketWorkspaceActions = map[string]bool{"ws-scan": true, "ws-clean": true, "ws-delete": true, "ws-trash": true,
	"ws-restore": true, "ws-usage": true, "ws-holders": true, "ws-end": true}

const marketWorkspaceMaxBody = 512 * 1024

func init() {
	registerRoutes(route{methods("POST"), exact(MarketWorkspacePath), (*App).handleMarketWorkspace})
}

func marketWorkspaceSig(secret, seat string, exp int64, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v1\n" + seat + "\n" + marketActWorkspace + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// wsHygieneRun runs one worker action (tests swap it).
var wsHygieneRun = func(a *App, ctx context.Context, action string, id int64, username string, args json.RawMessage) (json.RawMessage, error) {
	v, ok := sharedWSWorkers.Load(a)
	if !ok {
		return nil, errNoWorker
	}
	var payload any
	if len(args) > 0 {
		payload = args
	}
	return v.(*OpsWorker).RunHygiene(ctx, action, id, username, payload)
}

var errNoWorker = errors.New("no ops worker")

func (a *App) handleMarketWorkspace(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	q := r.URL.Query()
	deny := func(code int, reason string) (*response, error) {
		seat := q.Get("seat")
		if len(seat) > 16 {
			seat = seat[:16]
		}
		a.logf("instance: market workspace refused seat=%q reason=%s status=%d", seat, reason, code)
		return deskReply(code, map[string]any{"ok": false, "error": reason}), nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, marketWorkspaceMaxBody+1))
	if err != nil || len(body) > marketWorkspaceMaxBody {
		return deny(http.StatusRequestEntityTooLarge, "body")
	}
	seat, nonce := q.Get("seat"), q.Get("n")
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	now := a.nowUnix()
	if err != nil || !platformRefRe.MatchString(seat) || !marketNonceRe.MatchString(nonce) || exp <= now || exp > now+marketLinkMaxTTL {
		return deny(http.StatusForbidden, "bad_link")
	}
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, err
	}
	row, err := a.Store.Row(ctx, "SELECT user_id,secret FROM market_seats WHERE seat_ref=?", seat)
	if err != nil {
		return nil, err
	}
	if row == nil || !hmac.Equal([]byte(marketWorkspaceSig(pyStr(row["secret"]), seat, exp, nonce, body)), []byte(strings.ToLower(q.Get("sig")))) {
		return deny(http.StatusForbidden, "bad_sig")
	}
	var req struct {
		Action string          `json:"action"`
		Args   json.RawMessage `json:"args,omitempty"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || !marketWorkspaceActions[req.Action] {
		return deny(http.StatusBadRequest, "bad_action")
	}
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", now); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", nonce, exp); err != nil {
		return deny(http.StatusForbidden, "used")
	}
	uid, _ := toInt64(row["user_id"])
	u, err := a.usrGetUser(ctx, a.Store.DB, uid)
	if err != nil {
		return nil, err
	}
	if u == nil || pyStr(u["status"]) != "active" {
		return deny(http.StatusConflict, "inactive")
	}
	out, err := wsHygieneRun(a, ctx, req.Action, uid, pyStr(u["username"]), req.Args)
	if errors.Is(err, errNoWorker) {
		return deskReply(http.StatusOK, map[string]any{"ok": true, "result": map[string]any{"state": "private"}}), nil
	}
	if err != nil {
		a.logf("instance: market workspace %s seat=%q failed", req.Action, seat[:16])
		return deskReply(http.StatusBadGateway, map[string]any{"ok": false, "error": "worker"}), nil
	}
	if req.Action == "ws-clean" || req.Action == "ws-delete" || req.Action == "ws-restore" || req.Action == "ws-end" {
		_ = a.audit(ctx, nil, "market:"+seat, "market.workspace_"+strings.TrimPrefix(req.Action, "ws-"), seat, "shared workspace hygiene (user-initiated)")
	}
	return deskReply(http.StatusOK, map[string]any{"ok": true, "result": json.RawMessage(out)}), nil
}
