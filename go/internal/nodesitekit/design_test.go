package sitekit

import (
	"regexp"
	"strings"
	"testing"
)

// The node copy of the design system equals the centre copy byte for byte
// (one shared file: shared/ui/chrome/design-system.css).
func TestDesignCSSMatchesCentre(t *testing.T) {
	want := centreFile(t, "../../../shared/ui/chrome/design-system.css")
	if DesignCSS() != string(want) {
		t.Fatal("go/internal/nodesitekit/chrome/design-system.css differs from shared/ui/chrome/design-system.css: copy the shared file (never edit the node copy)")
	}
}

func TestDesignHead(t *testing.T) {
	h := ChromeHead()
	if !strings.HasSuffix(h, DesignHead()) {
		t.Fatal("design system must be the last stylesheet in the chrome head")
	}
	if strings.Contains(DesignHead(), darkCentre+" ") || !strings.Contains(DesignHead(), darkNode) {
		t.Fatal("dark selectors not widened to data-ow-color-scheme")
	}
	// The node adapter uses tokens only: no raw colours.
	if m := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\(`).FindString(nodeDesignCSS); m != "" {
		t.Fatalf("raw colour %q in chrome/node-design.css; use --ds-* tokens", m)
	}
}
