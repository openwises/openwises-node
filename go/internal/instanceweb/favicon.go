package instanceweb

import (
	_ "embed"
	"net/http"
)

// faviconICO is the central site's icon (https://openwises.com/favicon.ico,
// 16/32/48 px, sha256 80bdcebc6d2fff4c8a3ded528710c37f2bcbb7f6498fa05ff1f94856bf76a174),
// embedded so every instance answers /favicon.ico without a static-dir
// change.
//
//go:embed assets/favicon.ico
var faviconICO []byte

func init() {
	routes = append(routes, route{methods("GET", "HEAD"), exact("/favicon.ico"), func(a *App, _ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
		resp := newResponse(200)
		resp.header.Set("Content-Type", "image/x-icon")
		resp.header.Set("Cache-Control", "public, max-age=86400")
		resp.body = faviconICO
		return resp, nil
	}})
}
