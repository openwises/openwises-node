package nodeconfig

// owner_op.go — the centre side of the sharer's back office (phase 1,
// 2026-12-11). The owner asks the centre (Desktop API or the main site);
// the centre signs the exact request bytes with the node's admin sign-in
// key and posts them to the node:
//
//	POST https://<node>/market/owner?iid=&exp=&n=&sig=   {"op":"...","args":{...}}
//	sig = HMAC-SHA256(sso_secret, "owop1\n"+iid+"\n"+exp+"\n"+n+"\n"+sha256hex(body))
//
// (node side: instanceweb/market_owner.go). The owner is checked here on
// every call; the key never leaves the centre and the node.

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
)

// OwnerOpPath is the node route; OwnerOpTTL how long one signed request
// lives (the node accepts at most 120 s).
const (
	OwnerOpPath = "/market/owner"
	OwnerOpTTL  = 60
)

// OwnerOps are the operations a node accepts on OwnerOpPath.
var OwnerOps = map[string]bool{"status": true, "upstream.list": true, "upstream.start": true, "upstream.finish": true,
	"upstream.cancel": true, "upstream.remove": true, "seat.pause": true, "seat.resume": true, "update.now": true, "update.settings": true}

// OwnerOpSig is the request signature (the node computes the same).
func OwnerOpSig(secret, iid string, exp int64, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owop1\n" + iid + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// OwnerOpTarget is one signed node request.
type OwnerOpTarget struct {
	URL  string // https://<node>/market/owner?iid=&exp=&n=&sig=
	Host string
}

// OwnerOpCall signs body for owner's node instanceID. ErrNotOwner when the
// node is not the owner's (or was removed), ErrNoHost while the node has no
// hostname or never applied a configuration (it holds no key yet).
func (s *Service) OwnerOpCall(owner, instanceID string, body []byte) (*OwnerOpTarget, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return nil, err
	}
	if s.Removed(instanceID) {
		return nil, ErrNotOwner
	}
	host, err := s.NodeHost(instanceID)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, ErrNoHost
	}
	var secret string
	var applied int64
	err = s.DB.QueryRow(`SELECT sso_secret,applied_rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&secret, &applied)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (applied == 0 || secret == "")) {
		return nil, ErrNoHost
	}
	if err != nil {
		return nil, err
	}
	exp, n := s.now()+OwnerOpTTL, randHex(16)
	q := url.Values{"iid": {instanceID}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n}, "sig": {OwnerOpSig(secret, instanceID, exp, n, body)}}
	return &OwnerOpTarget{URL: "https://" + host + OwnerOpPath + "?" + q.Encode(), Host: host}, nil
}
