package sitekit

import (
	"regexp"
	"testing"
)

// The signed-in node pages use the centre's page column (same
// width, side padding and centred column as openwises.com): main.wide in
// website/site-components.css is width calc(100% - 48px), max-width 1160px,
// calc(100% - 32px) at <=680px. node-design.css .ow-node-app must say the
// same, so a centre change fails here until the node follows.
func TestNodeColumnMatchesCentre(t *testing.T) {
	raw := centreFile(t, "../../../website/site-components.css")
	centre := string(raw)
	wide := regexp.MustCompile(`main\.wide\{box-sizing:border-box;width:calc\(100% - (\d+)px\);max-width:(\d+)px;padding-left:0;padding-right:0;margin-left:auto;margin-right:auto\}`).FindStringSubmatch(centre)
	narrow := regexp.MustCompile(`@media\(max-width:(\d+)px\)\{[^{}]*main\.wide\{width:calc\(100% - (\d+)px\)\}`).FindStringSubmatch(centre)
	if wide == nil || narrow == nil {
		t.Fatal("centre main.wide column rule not found in website/site-components.css")
	}
	node := regexp.MustCompile(`\.ow-node-app\{display:block;width:calc\(100% - (\d+)px\);max-width:(\d+)px;min-height:0;margin:0 auto\}`).FindStringSubmatch(nodeDesignCSS)
	nodeNarrow := regexp.MustCompile(`@media\(max-width:(\d+)px\)\{\n :root body \.ow-node-app\{width:calc\(100% - (\d+)px\)\}`).FindStringSubmatch(nodeDesignCSS)
	if node == nil || nodeNarrow == nil {
		t.Fatal(".ow-node-app column rule not found in chrome/node-design.css")
	}
	if node[1] != wide[1] || node[2] != wide[2] || nodeNarrow[1] != narrow[1] || nodeNarrow[2] != narrow[2] {
		t.Fatalf("node column %v/%v differs from the centre's main.wide %v/%v", node[1:], nodeNarrow[1:], wide[1:], narrow[1:])
	}
}
