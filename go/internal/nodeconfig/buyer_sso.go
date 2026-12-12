package nodeconfig

// Buyer sign-in (owner 2026-11-12): a main-site customer who bought a seat
// on a node signs in to that node's portal with the main-site account
// (the node login's 「用 OpenWises 账号登录」) and goes straight on to the
// seat's cloud IDE. Same shape as the admin sign-in:
//
//	node GET /portal/sso/start  -> centre BuyerSSOPath?instance_id=&host=&state=
//	centre: signed-in customer, a seat of theirs on that node (seat_market)
//	        -> https://<node host>/portal/sso?iid=&state=&seat=&exp=&n=&sig=
//	sig = HMAC-SHA256(secret, "owbuyer1\n"+iid+"\n"+host+"\n"+state+"\n"+seat+"\n"+exp+"\n"+n)
//
// No seat on the node and the node's start sent v=2 (it understands it):
// the account assertion /portal/sso?iid=&state=&acct=&em=&exp=&n=&sig=,
// sig = BuyerAccountSig ("owbuyer2"), so the node can sign in a node user
// linked to this account or with the same verified email (BuyerAccountSSO).
//
// The secret is the node's admin sign-in key (node_config.sso_secret); the
// distinct "owbuyer1" prefix keeps a buyer assertion from ever passing as
// an admin one. With several seats on the node the customer picks one
// (ErrChooseSeat; BuyerSeats lists them).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"openwises/platform/internal/apiaccess"
)

const (
	// BuyerSSOPath is the centre page the node's buyer sign-in goes through.
	BuyerSSOPath = "/account/nodes/buyer-sso"
	// NodeBuyerSSOPath takes the signed assertion on the node.
	NodeBuyerSSOPath = "/portal/sso"
)

var (
	ErrNoSeat     = &Error{"no_seat", "你的 OpenWises 账号在这个节点没有席位。请用节点账号登录，或先在主站购买。", "Your OpenWises account has no seat on this node. Sign in with the node account, or buy a seat on the main site first."}
	ErrChooseSeat = &Error{"choose_seat", "请选择要进入的席位。", "Choose the seat to open."}
)

// BuyerSSOSig is the buyer assertion signature (the node computes the same).
func BuyerSSOSig(secret, iid, host, state, seat string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owbuyer1\n" + iid + "\n" + host + "\n" + state + "\n" + seat + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// BuyerSeat is one of the customer's seats on a node.
type BuyerSeat struct {
	Ref     string
	Created int64
}

// BuyerSeats lists customer's seats on instanceID, newest first.
func (s *Service) BuyerSeats(customer, instanceID string) ([]BuyerSeat, error) {
	if customer == "" || !instanceRe.MatchString(instanceID) {
		return nil, nil
	}
	rows, err := s.DB.Query(`SELECT seat_ref,created FROM seat_market WHERE customer_id=? AND instance_id=? ORDER BY created DESC,seat_ref LIMIT 50`,
		customer, instanceID)
	if err != nil {
		if missingTable(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []BuyerSeat
	for rows.Next() {
		var b BuyerSeat
		if err := rows.Scan(&b.Ref, &b.Created); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// BuyerSSO checks that customer holds seat (or, when seat is "", their
// only seat) on the node and returns the node URL with the signed
// assertion. host must be one of the node's own hostnames.
func (s *Service) BuyerSSO(customer, instanceID, host, state, seat string) (string, error) {
	return s.BuyerSSOLang(customer, instanceID, host, state, seat, "")
}

// BuyerSSOLang is BuyerSSO carrying the customer's site language (zh/en).
func (s *Service) BuyerSSOLang(customer, instanceID, host, state, seat, lang string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if !stateRe.MatchString(state) || !instanceRe.MatchString(instanceID) || (seat != "" && !seatRefRe.MatchString(seat)) {
		return "", ErrState
	}
	if err := s.refuseSuspended(instanceID); err != nil {
		return "", err
	}
	seats, err := s.BuyerSeats(customer, instanceID)
	if err != nil {
		return "", err
	}
	if len(seats) == 0 {
		return "", ErrNoSeat
	}
	if seat == "" {
		if len(seats) > 1 {
			return "", ErrChooseSeat
		}
		seat = seats[0].Ref
	} else {
		found := false
		for _, b := range seats {
			found = found || b.Ref == seat
		}
		if !found {
			return "", ErrNoSeat
		}
	}
	secret, err := s.buyerNodeSecret(instanceID, host)
	if err != nil {
		return "", err
	}
	exp := s.now() + AssertionTTL
	n := randHex(16)
	q := url.Values{"iid": {instanceID}, "state": {state}, "seat": {seat}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
		"sig": {BuyerSSOSig(secret, instanceID, host, state, seat, exp, n)}}
	s.addAPIGrant(q, customer, secret, instanceID, host, state, n)
	addLang(q, lang, secret, instanceID, host, state, n)
	s.addMethods(q, secret, instanceID, host, state, n)
	return "https://" + host + NodeBuyerSSOPath + "?" + q.Encode(), nil
}

// buyerNodeSecret checks that host is one of the node's own hostnames and
// returns the node's sign-in key.
func (s *Service) buyerNodeSecret(instanceID, host string) (string, error) {
	hosts, err := s.nodeHosts(instanceID)
	if err != nil {
		return "", err
	}
	okHost := false
	for _, h := range hosts {
		okHost = okHost || h == host
	}
	if len(hosts) == 0 {
		return "", ErrNoHost
	}
	if !okHost {
		return "", ErrState
	}
	var secret string
	var applied int64
	err = s.DB.QueryRow(`SELECT sso_secret,applied_rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&secret, &applied)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (applied == 0 || secret == "")) {
		return "", ErrNoHost
	}
	return secret, err
}

// BuyerAccountSig signs the account assertion (owner 2026-11-12: one
// account for the platform). em is AccountEmailHash of the verified
// address, "" when the address is not verified.
func BuyerAccountSig(secret, iid, host, state, acct, em string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owbuyer2\n" + iid + "\n" + host + "\n" + state + "\n" + acct + "\n" + em + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// AccountEmailHash proves the verified email to a node without sending it:
// the node compares it with the same hash of its users' emails.
func AccountEmailHash(secret, email string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owemail1\n" + strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(m.Sum(nil))
}

// BuyerAccountSSO is the sign-in for a customer without a seat on a node
// that understands it (the node's start sent v=2): the node signs in the
// node user linked to this account, links an existing node user with the
// same verified email, or binds an invite; otherwise it refuses. The
// address itself never leaves the centre.
func (s *Service) BuyerAccountSSO(customer, email string, verified bool, instanceID, host, state string) (string, error) {
	return s.BuyerAccountSSOLang(customer, email, verified, instanceID, host, state, "")
}

// BuyerAccountSSOLang is BuyerAccountSSO carrying the site language.
func (s *Service) BuyerAccountSSOLang(customer, email string, verified bool, instanceID, host, state, lang string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if customer == "" || !stateRe.MatchString(state) || !instanceRe.MatchString(instanceID) {
		return "", ErrState
	}
	if err := s.refuseSuspended(instanceID); err != nil {
		return "", err
	}
	secret, err := s.buyerNodeSecret(instanceID, host)
	if err != nil {
		return "", err
	}
	em := ""
	if verified && strings.TrimSpace(email) != "" {
		em = AccountEmailHash(secret, email)
	}
	exp := s.now() + AssertionTTL
	n := randHex(16)
	q := url.Values{"iid": {instanceID}, "state": {state}, "acct": {customer}, "em": {em}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
		"sig": {BuyerAccountSig(secret, instanceID, host, state, customer, em, exp, n)}}
	s.addAPIGrant(q, customer, secret, instanceID, host, state, n)
	addLang(q, lang, secret, instanceID, host, state, n)
	s.addMethods(q, secret, instanceID, host, state, n)
	return "https://" + host + NodeBuyerSSOPath + "?" + q.Encode(), nil
}

// APIGrantSig signs the API grant on a sign-in assertion; the node
// (modproxy.APIAccessSig) computes the same.
func APIGrantSig(secret, iid, host, state, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owapi1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\n1"))
	return hex.EncodeToString(m.Sum(nil))
}

// APIGrantsEnabled is off (Kris 11-22): API access outside the workspace
// is hidden everywhere until the address-leak issue is fixed, so no
// sign-in carries the grant and nodes drop it on the next sign-in.
const APIGrantsEnabled = false

// addAPIGrant adds api=1&asig=… when the platform admin allowed API calls
// from outside the workspace for customer (apiaccess). Nothing is added
// otherwise: a node treats a missing grant as no access, and nodes that
// predate the grant ignore the extra parameters.
func (s *Service) addAPIGrant(q url.Values, customer, secret, iid, host, state, nonce string) {
	if !APIGrantsEnabled || !apiaccess.Allowed(context.Background(), s.DB, customer) {
		return
	}
	q.Set("api", "1")
	q.Set("asig", APIGrantSig(secret, iid, host, state, nonce))
}

// LangSig signs the site language on a sign-in assertion; the node
// computes the same.
func LangSig(secret, iid, host, state, nonce, lang string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owlang1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\n" + lang))
	return hex.EncodeToString(m.Sum(nil))
}

// addLang adds lang=zh|en&lsig=… so the node user (and the cloud IDE)
// follows the main-site language; anything else adds nothing.
func addLang(q url.Values, lang, secret, iid, host, state, nonce string) {
	if lang != "zh" && lang != "en" {
		return
	}
	q.Set("lang", lang)
	q.Set("lsig", LangSig(secret, iid, host, state, nonce, lang))
}
