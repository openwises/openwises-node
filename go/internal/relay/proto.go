package relay

import (
	"net/url"
	"regexp"
)

// Control messages on a leg before it is spliced (JSON text frames).
// relay -> node: {"t":"ping","id":N} | {"t":"open","q":"<link query>"}
// node -> relay: {"t":"pong","id":N} | {"t":"opened"} | {"t":"refused","status":403}
type Ctrl struct {
	T      string `json:"t"`
	ID     int64  `json:"id,omitempty"`
	Q      string `json:"q,omitempty"`
	Status int    `json:"status,omitempty"`
}

var nodeRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// ValidNode: node ids are centre instance ids.
func ValidNode(s string) bool { return nodeRe.MatchString(s) }

// linkKeys are the only parameters of a channel link passed to the node.
var linkKeys = []string{"seat", "act", "exp", "n", "sig"}

// LinkQuery keeps only the channel-link parameters (act must be "channel").
func LinkQuery(q url.Values) (string, bool) {
	if q.Get("act") != "channel" {
		return "", false
	}
	out := url.Values{}
	for _, k := range linkKeys {
		v := q.Get(k)
		if v == "" || len(v) > 256 {
			return "", false
		}
		out.Set(k, v)
	}
	return out.Encode(), true
}
