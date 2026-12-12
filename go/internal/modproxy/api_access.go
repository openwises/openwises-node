package modproxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

// Public API access per user (owner 2026-11-14): on this node, calling the
// API from outside the cloud workspace (the public /v1 through the tunnel)
// needs the platform admin's grant for the user's openwises.com account.
// The node learns the grant at sign-in (APIAccessParam / APIAccessSig on
// the centre's assertion) and keeps it in kv_store APIAccessKey(uid) = "1".
// Missing = no access. Workspace use and the node's own services (desktop
// chat) are not affected.

// APIAccessKey is the kv_store key of a user's grant.
func APIAccessKey(uid int64) string { return "api_access_user:" + strconv.FormatInt(uid, 10) }

// APIAccessSig signs the grant on the centre's sign-in assertion.
func APIAccessSig(secret, iid, host, state, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owapi1\n" + iid + "\n" + host + "\n" + state + "\n" + nonce + "\n1"))
	return hex.EncodeToString(m.Sum(nil))
}

// APIAccessMessage is the refusal for public API calls without the grant.
const APIAccessMessage = "这个账号没有开通外部 API 调用，请在云端工作区内使用。 / This account is not enabled for API calls from outside the cloud workspace; use it inside your workspace."

// publicRequest reports a request that came in through the public entry
// (the tunnel sets Cf-Connecting-Ip) or from a non-local peer.
func publicRequest(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")) != "" {
		return true
	}
	_, _, local := localPeer(r)
	return !local
}

func (p *Proxy) apiAccess(ctx context.Context, uid int64) bool {
	v, ok, err := (KV{DB: p.db, Cipher: p.cipher}).Get(ctx, APIAccessKey(uid))
	return err == nil && ok && v == "1"
}

// apiAccessGate refuses a public request whose user has no API grant; it
// reports true when a refusal was written.
func (p *Proxy) apiAccessGate(w http.ResponseWriter, r *http.Request, uid int64) bool {
	if !publicRequest(r) || p.apiAccess(r.Context(), uid) {
		return false
	}
	writeJSON(w, 403, errorJSON(APIAccessMessage, "permission_error"), hdr{"X-Should-Retry", "false"})
	return true
}
