package nodeconfig

// seat_node_state.go — what the node itself says about each main-site seat
// (Kris 2026-12-11: centre kept seats 「有效」 that the node had already
// ended, and Desktop showed those instead of the live seat).
//
// The node's workspace report (workspace.go) lists every node account of
// a main-site seat with readiness codes; "account_expired" means the node
// account's access end has passed. That report is the node's authoritative
// seat list: seatcheckout.NodeReconcilePass ends centre seats the node keeps
// reporting as ended (or no longer reports), and the Desktop API never
// offers such a seat as usable.

import "encoding/json"

// Node seat states (SeatNodeStates).
const (
	// SeatNodeLive: the node's latest fresh report has the seat's account
	// and its access has not ended.
	SeatNodeLive = "live"
	// SeatNodeEnded: the node's latest fresh report says the account's
	// access has ended (account_expired).
	SeatNodeEnded = "ended"
)

// SeatDocEnded reports whether a stored workspace document (node_seat_workspace.doc)
// says the seat's node account has ended. ok=false: unreadable document.
func SeatDocEnded(doc string) (ended, ok bool) {
	var w struct {
		Missing []string `json:"missing"`
	}
	if json.Unmarshal([]byte(doc), &w) != nil {
		return false, false
	}
	for _, m := range w.Missing {
		if m == "account_expired" {
			return true, true
		}
	}
	return false, true
}

// SeatNodeStates is, per seat ref, SeatNodeLive or SeatNodeEnded from the
// node's latest workspace report when that report is fresh
// (WorkspaceFresh); seats without a fresh report are absent (unknown).
func (s *Service) SeatNodeStates(refs []string) map[string]string {
	out := map[string]string{}
	for _, ref := range refs {
		var doc string
		var updated int64
		if err := s.DB.QueryRow(`SELECT doc,updated FROM node_seat_workspace WHERE seat_ref=?`, ref).Scan(&doc, &updated); err != nil || s.now()-updated > WorkspaceFresh {
			continue
		}
		if ended, ok := SeatDocEnded(doc); ok {
			out[ref] = map[bool]string{true: SeatNodeEnded, false: SeatNodeLive}[ended]
		}
	}
	return out
}
