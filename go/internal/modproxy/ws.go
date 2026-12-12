package modproxy

// The cloud IDE WebSocket bridge was removed (2026-12-05, Desktop-only):
// every WebSocket upgrade is answered 403 (proxy.go ServeHTTP).

import (
	"net/http"
	"strings"
)

// isWebSocketUpgrade is uvicorn's websocket scope test: a "connection"
// header token "upgrade" and upgrade == "websocket" (case-insensitive).
func isWebSocketUpgrade(r *http.Request) bool {
	conn := false
	for _, v := range r.Header.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				conn = true
			}
		}
	}
	if !conn {
		return false
	}
	ups := r.Header.Values("Upgrade")
	return len(ups) > 0 && strings.EqualFold(ups[len(ups)-1], "websocket")
}
