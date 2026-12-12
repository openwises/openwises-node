package nodeconfig

// methods.go — the enterprise methods switch (-15a). With the admin flag
// node_policy.methods_all on, every buyer sign-in assertion to that node
// carries
//
//	methods=all&msig=HMAC-SHA256(secret, "owmethods1\n"+iid+"\n"+host+"\n"+state+"\n"+n+"\nall")
//
// and the node (1.0.16 instanceweb portal_sso.go, kv portal_all_methods:<uid>)
// shows that user every way in (browser IDE / VS Code) on a Desktop-only
// node; a sign-in without a valid msig turns it off again. The secret is
// the node's admin sign-in key node_config.sso_secret — the same per-node
// key as the buyer assertion itself and the asig / lsig extras; the
// distinct "owmethods1" prefix keeps it from passing as any other
// signature. The assertion is a browser redirect, not the node-config
// document, because the signature binds the sign-in's state and nonce.
//
// Sent only to nodes whose agent declared the cap "methods" in its
// node-config request (node_caps); older nodes never see the parameters.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
)

// CapMethods is the capability of a node that honours methods=all.
const CapMethods = "methods"

// MethodsSig signs methods=all on a sign-in assertion; the node computes
// the same.
func MethodsSig(secret, iid, host, state, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owmethods1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\nall"))
	return hex.EncodeToString(m.Sum(nil))
}

// nodeHasCap reports whether instanceID's agent last declared c.
func (s *Service) nodeHasCap(instanceID, c string) bool {
	var caps string
	if s.DB.QueryRow(`SELECT caps FROM node_caps WHERE instance_id=?`, instanceID).Scan(&caps) != nil {
		return false
	}
	return hasCap(strings.Split(caps, ","), c)
}

// MethodsAllActive reports whether buyers on instanceID get methods=all
// (flag on and the node declared CapMethods).
func (s *Service) MethodsAllActive(instanceID string) bool {
	return s.NodePolicyOf(instanceID).MethodsAll && s.nodeHasCap(instanceID, CapMethods)
}

// addMethods adds methods=all&msig=… when the node's enterprise switch is
// on and the node understands it.
func (s *Service) addMethods(q url.Values, secret, iid, host, state, nonce string) {
	if !s.MethodsAllActive(iid) {
		return
	}
	q.Set("methods", "all")
	q.Set("msig", MethodsSig(secret, iid, host, state, nonce))
}
