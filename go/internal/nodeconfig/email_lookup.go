package nodeconfig

// Email lookup for node admins (owner 2026-11-12): to link a node user to
// a main-site account by email, the node asks the centre which main-site
// account a verified email belongs to (co-admins, the other first use, were
// cancelled 2026-11-13). The node authenticates with its
// sign-in key; the answer is only the account id (or "none").
//
//	POST EmailLookupPath  instance_id=&email=&ts=&sig=
//	sig = HMAC-SHA256(node secret, "owlookup1\n"+instance_id+"\n"+email+"\n"+ts)
//	(email lower-cased and trimmed; ts within 120 s of the centre clock)

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// EmailLookupPath is the centre endpoint nodes call.
const EmailLookupPath = "/account/nodes/email-lookup"

var (
	ErrLookupAuth = errors.New("nodeconfig: lookup not authenticated")
	ErrNoAccount  = errors.New("nodeconfig: no verified account")
)

// EmailLookupSig is the node's request signature.
func EmailLookupSig(secret, instanceID, email string, ts int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owlookup1\n" + instanceID + "\n" + strings.ToLower(strings.TrimSpace(email)) + "\n" + strconv.FormatInt(ts, 10)))
	return hex.EncodeToString(m.Sum(nil))
}

// LookupVerifiedEmail returns the id of the enabled account whose verified
// email is email, for an authenticated node request.
func (s *Service) LookupVerifiedEmail(instanceID, email string, ts int64, sig string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	now := s.now()
	if !instanceRe.MatchString(instanceID) || email == "" || len(email) > 254 || ts < now-AssertionTTL || ts > now+AssertionTTL {
		return "", ErrLookupAuth
	}
	var secret string
	var applied int64
	err := s.DB.QueryRow(`SELECT sso_secret,applied_rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&secret, &applied)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (applied == 0 || secret == "")) {
		return "", ErrLookupAuth
	}
	if err != nil {
		return "", err
	}
	if !hmac.Equal([]byte(EmailLookupSig(secret, instanceID, email, ts)), []byte(strings.ToLower(sig))) {
		return "", ErrLookupAuth
	}
	var id string
	err = s.DB.QueryRow(`SELECT id FROM accounts WHERE lower(email)=? AND verified=1 AND disabled=0`, email).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoAccount
	}
	return id, err
}
