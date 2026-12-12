package affiliate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// PayoutHTTP is the injectable JSON-over-HTTP function the PayPal
// payout flow uses; it mirrors Python's payout_http callable, which
// receives (method, url, headers, data) and returns the decoded JSON
// body of any type. data is nil for bodyless requests.
type PayoutHTTP func(method, url string, headers map[string]string, data []byte) (any, error)

// httpJSON is the default PayoutHTTP, mirroring _http_json: a plain
// urllib-style request with a 30 second timeout; HTTP error statuses
// and undecodable bodies are errors.
func httpJSON(method, url string, headers map[string]string, data []byte) (any, error) {
	var body io.Reader
	if data != nil {
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Never transparently repeat a money POST, including redirect/replay paths.
	req.GetBody = nil
	resp, err := (&http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("payout response exceeds limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}

type paypalCfg struct {
	base   string
	id     string
	secret string
}

// paypalConfig mirrors _paypal_config: both credentials must be
// present in the environment; mode "live" selects the live API host,
// anything else the sandbox host.
func paypalConfig() (paypalCfg, bool) {
	cid := os.Getenv("AFFILIATE_PAYPAL_CLIENT_ID")
	sec := os.Getenv("AFFILIATE_PAYPAL_CLIENT_SECRET")
	if cid == "" || sec == "" {
		return paypalCfg{}, false
	}
	base := "https://api-m.sandbox.paypal.com"
	if os.Getenv("AFFILIATE_PAYPAL_MODE") == "live" {
		base = "https://api-m.paypal.com"
	}
	return paypalCfg{base: base, id: cid, secret: sec}, true
}

func payoutRef(value any) bool {
	s, ok := value.(string)
	return ok && payoutRefRe.MatchString(s)
}

func moneyValue(amount int64) string {
	return fmt.Sprintf("%d.%02d", amount/100, amount%100)
}

// paypalPayout mirrors _paypal_payout. It returns the batch id and the
// reconciled batch status. A NotSubmitted error is minted only before
// the payouts POST is invoked; once invoked, a lost or malformed
// response yields PayoutUncertain.
func (s *Service) paypalPayout(req *PayoutRequest) (string, string, error) {
	cfg, ok := paypalConfig()
	if !ok {
		return "", "", &NotSubmitted{Msg: "PayPal is not configured."}
	}
	// A token failure is locally known to precede any payout submission.
	var access string
	var body []byte
	func() {
		basic := base64.StdEncoding.EncodeToString([]byte(cfg.id + ":" + cfg.secret))
		resp, err := s.http("POST", cfg.base+"/v1/oauth2/token",
			map[string]string{"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"},
			[]byte("grant_type=client_credentials"))
		if err != nil {
			return
		}
		m, isMap := resp.(map[string]any)
		if !isMap {
			return
		}
		tok, isStr := m["access_token"].(string)
		if !isStr || tok == "" {
			return
		}
		access = tok
		body = payoutPayload(req)
	}()
	if access == "" {
		return "", "", &NotSubmitted{Msg: "PayPal authentication unavailable; no payout was submitted."}
	}
	// Q33.b: the first (and only) submission is recorded before the
	// POST. A recorded earlier submission means a POST may have
	// happened: never POST again; the request goes to reconciliation.
	first, err := s.recordSubmission(req, cfg, body)
	if err != nil {
		return "", "", &NotSubmitted{Msg: "Payout submission could not be recorded; no payout was submitted."}
	}
	if !first {
		return "", "", &PayoutUncertain{Msg: "A PayPal payout was already submitted for this request; reconcile it instead of submitting again."}
	}
	// Once invoked, a lost/malformed response cannot establish
	// non-submission.
	uncertain := &PayoutUncertain{Msg: "PayPal payout outcome unknown; the payout stays uncertain until reconciled."}
	result, err := s.http("POST", cfg.base+"/v1/payments/payouts",
		map[string]string{"Authorization": "Bearer " + access, "Content-Type": "application/json"}, body)
	if err != nil {
		return "", "", uncertain
	}
	resultMap, isMap := result.(map[string]any)
	if !isMap {
		return "", "", uncertain
	}
	header, isMap := resultMap["batch_header"].(map[string]any)
	if !isMap {
		return "", "", uncertain
	}
	if !payoutRef(header["payout_batch_id"]) {
		return "", "", uncertain
	}
	batch := header["payout_batch_id"].(string)
	s.noteSubmissionBatch(req.ID, batch)
	status := ""
	if raw, present := header["batch_status"]; present {
		sv, isStr := raw.(string)
		if !isStr {
			return "", "", uncertain
		}
		status = sv
	}
	if status != "" && status != "SUCCESS" {
		return batch, status, nil
	}
	// Batch acceptance is not credit. Reconcile only fixed canonical
	// GET facts.
	detail, err := s.http("GET", cfg.base+"/v1/payments/payouts/"+batch,
		map[string]string{"Authorization": "Bearer " + access, "Content-Type": "application/json"}, nil)
	if err != nil {
		return batch, "UNVERIFIED", nil
	}
	return batch, verifyPayoutDetail(detail, req, batch), nil
}

// canonicalFeeOK mirrors _canonical_fee_ok: explicit canonical
// cent-exact provider money; missing is never zero.
func canonicalFeeOK(fee any, currency string) bool {
	m, ok := fee.(map[string]any)
	if !ok {
		return false
	}
	if c, _ := m["currency"].(string); c != currency {
		return false
	}
	raw, ok := m["value"].(string)
	if !ok || len(raw) > 32 {
		return false
	}
	return payoutFeeRe.MatchString(raw)
}

// verifyPayoutDetail mirrors _verify_payout_detail: only a canonical
// read-back whose two batch ids agree, whose single item is bound to
// this batch and this request, and whose receiver/amount/currency/fee
// all match can promote a batch to SUCCESS.
func verifyPayoutDetail(detail any, req *PayoutRequest, batch string) string {
	d, ok := detail.(map[string]any)
	if !ok || !payoutRef(batch) {
		return "UNVERIFIED"
	}
	dhead, ok := d["batch_header"].(map[string]any)
	if !ok {
		return "UNVERIFIED"
	}
	if v, _ := dhead["payout_batch_id"].(string); v != batch {
		return "UNVERIFIED"
	}
	sbh, ok := dhead["sender_batch_header"].(map[string]any)
	if !ok {
		return "UNVERIFIED"
	}
	if v, _ := sbh["sender_batch_id"].(string); v != "affiliate-payout-"+strconv.FormatInt(req.ID, 10) {
		return "UNVERIFIED"
	}
	// This API submitted exactly one item. Additional/duplicate items
	// are not an unambiguous proof for this request, even if one
	// sender id matches.
	items, ok := d["items"].([]any)
	if !ok || len(items) != 1 {
		return "UNVERIFIED"
	}
	matched, ok := items[0].(map[string]any)
	if !ok {
		return "UNVERIFIED"
	}
	if v, _ := matched["payout_batch_id"].(string); v != batch || !payoutRef(matched["payout_item_id"]) {
		return "UNVERIFIED"
	}
	pit, ok := matched["payout_item"].(map[string]any)
	if !ok {
		return "UNVERIFIED"
	}
	if v, _ := pit["sender_item_id"].(string); v != "payout-"+strconv.FormatInt(req.ID, 10) {
		return "UNVERIFIED"
	}
	amt, ok := pit["amount"].(map[string]any)
	if !ok {
		return "UNVERIFIED"
	}
	if v, _ := pit["receiver"].(string); v != req.Address {
		return "UNVERIFIED"
	}
	if v, _ := amt["value"].(string); v != moneyValue(req.Amount) {
		return "UNVERIFIED"
	}
	if v, _ := amt["currency"].(string); v != strings.ToUpper(req.Currency) {
		return "UNVERIFIED"
	}
	if !canonicalFeeOK(matched["payout_item_fee"], strings.ToUpper(req.Currency)) {
		return "UNVERIFIED"
	}
	tstatus, ok := matched["transaction_status"].(string)
	if !ok || tstatus == "" {
		return "UNVERIFIED"
	}
	if tstatus == "SUCCESS" {
		return "SUCCESS"
	}
	return "ITEM:" + tstatus
}

// ResolvePayout mirrors resolve_payout, the B2 conservative payout
// state machine:
//
//   - A repeat approve on a processing/uncertain request is
//     observation-only: it returns silently with zero provider calls.
//   - The provider path is claimed by a pending-only CAS into
//     'processing' before any provider call.
//   - _PayoutNotSubmitted is the only path back to 'pending', and it
//     is minted only before the payouts POST.
//   - Any other failure after the claim parks the request in
//     'uncertain' and raises PayoutUncertain; the request is never
//     released back to a rejectable state.
//   - A claimed batch whose reconciled status is not SUCCESS stays in
//     'processing' with a batch note. There is no automatic retry or
//     release: a separate reviewed reconciliation path (out of scope
//     for this port) must supply provider truth.
func (s *Service) ResolvePayout(ctx context.Context, rid int64, action, adminUID, note string) error {
	var batch, batchStatus string
	claimed := false
	if action == "paid" {
		peek, err := payoutRequestByID(ctx, s.a.DB(), rid)
		if err != nil {
			return err
		}
		if peek != nil && (peek.Status == "processing" || peek.Status == "uncertain") {
			return nil
		}
		_, configured := paypalConfig()
		if peek != nil && peek.Status == "pending" && peek.Method == "paypal" && configured {
			err := s.tx(ctx, true, func(conn *sql.Conn) error {
				current, e := payoutRequestByID(ctx, conn, rid)
				if e != nil {
					return e
				}
				if current == nil || current.Status != "pending" || !samePayout(current, peek) {
					return &Error{Msg: "Payout request changed; reload."}
				}
				ok, e := s.payoutBacking(ctx, conn, current)
				if e != nil {
					return e
				}
				if !ok {
					return &Error{Msg: "Payout source requires reconciliation."}
				}
				res, err := conn.ExecContext(ctx,
					"UPDATE affiliate_payout_requests SET status='processing' WHERE id=? AND status='pending'", peek.ID)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				claimed = n == 1
				return nil
			})
			if err != nil {
				return err
			}
			if !claimed {
				return &Error{Msg: "Payout request is not pending."}
			}
			b, st, perr := s.paypalPayout(peek)
			if perr != nil {
				var ns *NotSubmitted
				if errors.As(perr, &ns) {
					// This outcome is minted only before invoking
					// the payouts POST; it is the sole path back to
					// 'pending'.
					if err := s.tx(ctx, true, func(conn *sql.Conn) error {
						_, err := conn.ExecContext(ctx,
							"UPDATE affiliate_payout_requests SET status='pending' WHERE id=? AND status='processing'", peek.ID)
						return err
					}); err != nil {
						return err
					}
					return perr
				}
				if err := s.tx(ctx, true, func(conn *sql.Conn) error {
					_, err := conn.ExecContext(ctx,
						"UPDATE affiliate_payout_requests SET status='uncertain',note=? WHERE id=? AND status='processing'",
						"PayPal payout outcome unknown; sender_batch_id=affiliate-payout-"+strconv.FormatInt(peek.ID, 10), peek.ID)
					return err
				}); err != nil {
					return err
				}
				return &PayoutUncertain{Msg: "PayPal payout outcome unknown; the payout stays uncertain until reconciled."}
			}
			batch, batchStatus = b, st
		}
	}
	if claimed && batchStatus != "SUCCESS" {
		return s.tx(ctx, true, func(conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx,
				"UPDATE affiliate_payout_requests SET note=? WHERE id=? AND status='processing'",
				"PayPal batch "+batch+" ("+batchStatus+")", rid)
			return err
		})
	}
	return s.tx(ctx, true, func(conn *sql.Conn) error {
		req, err := payoutRequestByID(ctx, conn, rid)
		if err != nil {
			return err
		}
		if req == nil {
			return &Error{Msg: "Payout request is not pending."}
		}
		switch action {
		case "paid":
			expected := "pending"
			if claimed {
				expected = "processing"
			}
			if req.Status != expected {
				return &Error{Msg: "Payout request is not pending."}
			}
			backing, e := s.payoutBacking(ctx, conn, req)
			if e != nil {
				return e
			}
			if !claimed && !backing {
				return &Error{Msg: "Payout source requires reconciliation."}
			}
			if batch != "" {
				if _, err := conn.ExecContext(ctx,
					"UPDATE affiliate_payout_requests SET status='paid',handled_at=?,handled_by=?,note=? WHERE id=?",
					s.a.Now(), adminUID, "PayPal batch "+batch, req.ID); err != nil {
					return err
				}
			} else {
				if _, err := conn.ExecContext(ctx,
					"UPDATE affiliate_payout_requests SET status='paid',handled_at=?,handled_by=? WHERE id=?",
					s.a.Now(), adminUID, req.ID); err != nil {
					return err
				}
			}
			if _, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET paid_at=? WHERE payout_request_id=?", s.a.Now(), req.ID); err != nil {
				return err
			}
			if !backing {
				return s.holdPaidPayout(ctx, conn, req.ID)
			}
			return nil
		case "reject":
			if req.Status != "pending" {
				return &Error{Msg: "Payout request is not pending."}
			}
			var submitted int
			e := conn.QueryRowContext(ctx, `SELECT 1 FROM affiliate_payout_submissions WHERE request_id=?`, req.ID).Scan(&submitted)
			if e == nil {
				return &Error{Msg: "A recorded payout must be reconciled."}
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if req.Status != "pending" {
				return &Error{Msg: "Payout request is not pending."}
			}
			reason := note
			if reason == "" {
				reason = "Rejected"
			}
			if _, err := conn.ExecContext(ctx,
				"UPDATE affiliate_payout_requests SET status='rejected',handled_at=?,handled_by=?,note=? WHERE id=?",
				s.a.Now(), adminUID, reason, req.ID); err != nil {
				return err
			}
			return s.releasePayout(ctx, conn, req.ID)
		default:
			return &Error{Msg: "Invalid payout action."}
		}
	})
}

// ---------- Q33.b: submission record and reconciliation ----------

func senderBatchID(rid int64) string { return "affiliate-payout-" + strconv.FormatInt(rid, 10) }

func (c paypalCfg) env() string {
	if c.base == "https://api-m.paypal.com" {
		return "live"
	}
	return "sandbox"
}

// merchant identifies the PayPal app (client id digest; never the
// secret).
func (c paypalCfg) merchant() string {
	sum := sha256.Sum256([]byte(c.id))
	return hex.EncodeToString(sum[:8])
}

// recordSubmission stores the submission of req once; first=false when
// one is already recorded (no second POST).
func (s *Service) recordSubmission(req *PayoutRequest, cfg paypalCfg, payload []byte) (bool, error) {
	ctx := context.Background()
	sum := sha256.Sum256(payload)
	first := false
	err := s.tx(ctx, true, func(conn *sql.Conn) error {
		var already int
		e := conn.QueryRowContext(ctx, `SELECT 1 FROM affiliate_payout_submissions WHERE request_id=?`, req.ID).Scan(&already)
		if e == nil {
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		current, e := payoutRequestByID(ctx, conn, req.ID)
		if e != nil {
			return e
		}
		if current == nil || current.Status != "processing" || !samePayout(current, req) {
			return &Error{Msg: "Payout request changed before submission."}
		}
		ok, e := s.payoutBacking(ctx, conn, current)
		if e != nil {
			return e
		}
		if !ok {
			return &Error{Msg: "Payout source requires reconciliation."}
		}
		res, err := conn.ExecContext(ctx,
			"INSERT OR IGNORE INTO affiliate_payout_submissions(sender_batch_id,request_id,env,merchant,payload_sha256,first_submit_at) VALUES(?,?,?,?,?,?)",
			senderBatchID(req.ID), req.ID, cfg.env(), cfg.merchant(), hex.EncodeToString(sum[:]), s.a.Now())
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		first = n == 1
		return err
	})
	return first, err
}

// noteSubmissionBatch records the batch id PayPal returned (best
// effort: the request note carries it too).
func (s *Service) noteSubmissionBatch(rid int64, batch string) {
	ctx := context.Background()
	_ = s.tx(ctx, true, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, "UPDATE affiliate_payout_submissions SET batch_id=? WHERE request_id=? AND batch_id=''", batch, rid)
		return err
	})
}

// terminalItemFailures are PayPal item statuses after which the money
// did not and will not reach the receiver.
var terminalItemFailures = map[string]bool{"FAILED": true, "RETURNED": true, "BLOCKED": true, "REFUNDED": true, "REVERSED": true}

// ReconcilePayout settles a processing or uncertain PayPal payout from
// canonical PayPal facts only, without ever POSTing a payout:
//
//   - The request must have a recorded submission, and the configured
//     PayPal app (merchant) and environment must be the ones used for
//     it; otherwise nothing can be verified here.
//   - The batch is the recorded one; when the POST outcome was lost
//     (uncertain) an administrator supplies the batch id from the
//     PayPal dashboard. A batch already bound to another request, or a
//     different batch than the recorded one, is refused.
//   - GET /v1/payments/payouts/<batch> must pass verifyPayoutDetail
//     (sender batch/item ids of THIS request, receiver, amount,
//     currency, canonical fee). SUCCESS -> paid. A verified terminal
//     failure (FAILED/RETURNED/BLOCKED/REFUNDED/REVERSED) -> 'failed'
//     and the commissions return to approved (a new request gets a new
//     sender batch id). Anything else leaves the request unchanged.
//
// It returns the reconciled status text.
func (s *Service) ReconcilePayout(ctx context.Context, rid int64, adminUID, batchID string) (string, error) {
	req, err := payoutRequestByID(ctx, s.a.DB(), rid)
	if err != nil {
		return "", err
	}
	if req == nil || (req.Status != "processing" && req.Status != "uncertain") || req.Method != "paypal" {
		return "", &Error{Msg: "Only a processing or uncertain PayPal payout can be reconciled."}
	}
	var env, merchant, stored, payloadHash string
	err = s.a.DB().QueryRowContext(ctx, "SELECT env,merchant,batch_id,payload_sha256 FROM affiliate_payout_submissions WHERE request_id=?", rid).Scan(&env, &merchant, &stored, &payloadHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", &Error{Msg: "No recorded submission for this payout; check it in the PayPal dashboard."}
	}
	if err != nil {
		return "", err
	}
	expectedPayload := sha256.Sum256(payoutPayload(req))
	if hex.EncodeToString(expectedPayload[:]) != payloadHash {
		return "", &Error{Msg: "Recorded payout terms differ; reconcile manually."}
	}
	cfg, ok := paypalConfig()
	if !ok || cfg.env() != env || cfg.merchant() != merchant {
		return "", &Error{Msg: "The PayPal configuration differs from the one used for this payout; check it in the PayPal dashboard."}
	}
	batch := stored
	if batchID != "" {
		if !payoutRef(batchID) || (stored != "" && stored != batchID) {
			return "", &Error{Msg: "This batch id does not belong to the recorded submission."}
		}
		batch = batchID
	}
	if batch == "" {
		return "", &Error{Msg: "Enter the PayPal batch id of this payout (PayPal dashboard)."}
	}
	var other int64
	err = s.a.DB().QueryRowContext(ctx, "SELECT request_id FROM affiliate_payout_submissions WHERE batch_id=? AND request_id<>?", batch, rid).Scan(&other)
	if err == nil {
		return "", &Error{Msg: "This batch id is bound to another payout request."}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	access := ""
	basic := base64.StdEncoding.EncodeToString([]byte(cfg.id + ":" + cfg.secret))
	if resp, err := s.http("POST", cfg.base+"/v1/oauth2/token",
		map[string]string{"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"},
		[]byte("grant_type=client_credentials")); err == nil {
		if m, isMap := resp.(map[string]any); isMap {
			access, _ = m["access_token"].(string)
		}
	}
	if access == "" {
		return "", &Error{Msg: "PayPal authentication unavailable; try again later."}
	}
	result := "UNVERIFIED"
	detail, err := s.http("GET", cfg.base+"/v1/payments/payouts/"+batch,
		map[string]string{"Authorization": "Bearer " + access, "Content-Type": "application/json"}, nil)
	if err == nil {
		result = verifyPayoutDetail(detail, req, batch)
	}
	now := s.a.Now()
	err = s.tx(ctx, true, func(conn *sql.Conn) error {
		current, e := payoutRequestByID(ctx, conn, rid)
		if e != nil {
			return e
		}
		if current == nil || !samePayout(current, req) || (current.Status != "processing" && current.Status != "uncertain") {
			return &Error{Msg: "Payout request changed meanwhile; reload."}
		}
		var latestEnv, latestMerchant, latestBatch, latestPayload string
		if e = conn.QueryRowContext(ctx, `SELECT env,merchant,batch_id,payload_sha256 FROM affiliate_payout_submissions WHERE request_id=?`, rid).Scan(&latestEnv, &latestMerchant, &latestBatch, &latestPayload); e != nil {
			return e
		}
		if latestPayload != payloadHash || latestEnv != env || latestMerchant != merchant || (latestBatch != "" && latestBatch != batch) {
			return &Error{Msg: "Payout submission changed; reload."}
		}
		var conflicting int
		e = conn.QueryRowContext(ctx, `SELECT 1 FROM affiliate_payout_submissions WHERE batch_id=? AND request_id<>?`, batch, rid).Scan(&conflicting)
		if e == nil {
			return &Error{Msg: "This batch id is bound to another payout request."}
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		backing, e := s.payoutBacking(ctx, conn, current)
		if e != nil {
			return e
		}
		bind := ""
		if result != "UNVERIFIED" {
			// Verified as this request's batch: bind it.
			bind = batch
		}
		if _, err := conn.ExecContext(ctx, "UPDATE affiliate_payout_submissions SET last_check_at=?,last_result=?,batch_id=CASE WHEN batch_id='' THEN ? ELSE batch_id END WHERE request_id=?",
			now, result, bind, rid); err != nil {
			return err
		}
		switch {
		case result == "SUCCESS":
			res, err := conn.ExecContext(ctx, "UPDATE affiliate_payout_requests SET status='paid',handled_at=?,handled_by=?,note=? WHERE id=? AND status IN ('processing','uncertain')",
				now, adminUID, "PayPal batch "+batch+" (reconciled)", rid)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return &Error{Msg: "Payout request changed meanwhile; reload."}
			}
			if _, err := conn.ExecContext(ctx, "UPDATE affiliate_commissions SET paid_at=? WHERE payout_request_id=?", now, rid); err != nil {
				return err
			}
			if _, err = conn.ExecContext(ctx, "UPDATE affiliate_payout_submissions SET outcome='paid' WHERE request_id=?", rid); err != nil {
				return err
			}
			if !backing {
				return s.holdPaidPayout(ctx, conn, rid)
			}
			return nil
		case strings.HasPrefix(result, "ITEM:") && terminalItemFailures[strings.TrimPrefix(result, "ITEM:")]:
			res, err := conn.ExecContext(ctx, "UPDATE affiliate_payout_requests SET status='failed',handled_at=?,handled_by=?,note=? WHERE id=? AND status IN ('processing','uncertain')",
				now, adminUID, "PayPal batch "+batch+" "+strings.TrimPrefix(result, "ITEM:")+" (reconciled; commissions released)", rid)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return &Error{Msg: "Payout request changed meanwhile; reload."}
			}
			if err := s.releasePayout(ctx, conn, rid); err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, "UPDATE affiliate_payout_submissions SET outcome='failed' WHERE request_id=?", rid)
			return err
		}
		return nil
	})
	return result, err
}

// samePayout binds a provider invocation/read-back to the immutable local
// recipient and amount; status is checked independently at each transition.
func samePayout(a, b *PayoutRequest) bool {
	return a.ID == b.ID && a.AffiliateUser == b.AffiliateUser && a.Amount == b.Amount && a.Currency == b.Currency && a.Method == b.Method && a.Address == b.Address
}
func (s *Service) holdPaidPayout(ctx context.Context, q queryer, id int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE affiliate_payout_requests SET note=? WHERE id=?`, sourceHoldNote, id); err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, `UPDATE affiliate_commissions SET note=? WHERE payout_request_id=?`, sourceHoldNote, id); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES('payment-engine',?,?)`, "affiliate.paid_source_hold:"+strconv.FormatInt(id, 10), s.a.Now())
	return err
}

func payoutPayload(req *PayoutRequest) []byte {
	payload := map[string]any{
		"sender_batch_header": map[string]any{
			"sender_batch_id": "affiliate-payout-" + strconv.FormatInt(req.ID, 10),
			"email_subject":   "Your OpenWises payout",
			"email_message":   "Your affiliate payout has been sent.",
		},
		"items": []any{map[string]any{
			"recipient_type": "EMAIL",
			"amount":         map[string]any{"value": moneyValue(req.Amount), "currency": strings.ToUpper(req.Currency)},
			"receiver":       req.Address,
			"note":           "OpenWises affiliate payout",
			"sender_item_id": "payout-" + strconv.FormatInt(req.ID, 10),
		}},
	}
	body, _ := json.Marshal(payload)
	return body
}
