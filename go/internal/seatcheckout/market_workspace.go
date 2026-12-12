package seatcheckout

// market_workspace.go — centre side of 「清理重复文件」 (go-centre-94,
// docs/go-centre-94-storage-hygiene.md §1, decision (a)): Desktop asks the
// centre, the centre signs the exact body with the seat secret and posts it
// to the node route POST /market/workspace (node 1.0.30,
// instanceweb/market_hygiene.go).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/url"
	"strconv"
)

// WorkspacePath is the node hygiene route.
const WorkspacePath = "/market/workspace"

// WorkspaceTTL is the lifetime of one signed hygiene call in seconds (the
// node accepts at most 600).
const WorkspaceTTL = 120

// WorkspaceSig signs one hygiene body:
// HMAC-SHA256(secret, "v1\n"+seat+"\nws\n"+exp+"\n"+n+"\n"+hex(sha256(body))).
func WorkspaceSig(secret, seat string, exp int64, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v1\n" + seat + "\nws\n" + strconv.FormatInt(exp, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// WorkspaceTarget is where one signed hygiene call goes.
type WorkspaceTarget struct {
	URL        string // https://<node>/market/workspace?seat=&exp=&n=&sig=
	InstanceID string
}

// WorkspaceCall returns the signed node URL for body on the customer's own
// usable seat. Anything else (unknown seat, a seat of another account, an
// inactive seat, no node address) is ErrNoSeat.
func (s *Service) WorkspaceCall(customer, seat string, body []byte) (*WorkspaceTarget, error) {
	if !orderRefRe.MatchString(seat) {
		return nil, ErrNoSeat
	}
	subs, err := s.Subscriptions(customer)
	if err != nil {
		return nil, err
	}
	var x *Subscription
	for i := range subs {
		if subs[i].SeatRef == seat {
			x = &subs[i]
		}
	}
	if x == nil || !x.Usable(s.Now()) || x.Domain == "" {
		return nil, ErrNoSeat
	}
	var secret string
	if err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT reveal_secret FROM seat_market WHERE seat_ref=? AND customer_id=?`, seat, customer).Scan(&secret)
	}); err != nil {
		return nil, err
	}
	exp, nonce := s.Now()+WorkspaceTTL, randHex(16)
	q := url.Values{"seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {WorkspaceSig(secret, seat, exp, nonce, body)}}
	return &WorkspaceTarget{URL: "https://" + x.Domain + WorkspacePath + "?" + q.Encode(), InstanceID: x.InstanceID}, nil
}
