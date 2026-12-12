package directory

import (
	"strings"
	"testing"
)

// c91 #11: /network/ explanations sit behind a ?, never as inline lines.
func TestC91NetworkNotesBehindTips(t *testing.T) {
	d := tabsFixture(t, 0)
	for _, opts := range []RenderOpts{{}, {Region: "eu"}} {
		for _, lang := range []string{"zh", "en"} {
			page := mustRender(t, d, lang, opts)
			if strings.Contains(page, `<p class="small muted">这些地区正在准备节点`) || strings.Contains(page, `<p class="small muted">Nodes are being prepared`) {
				t.Fatalf("%s: inline soon note", lang)
			}
			if strings.Contains(page, "这些地区正在准备节点") && !strings.Contains(page, `role="tooltip"`) {
				t.Fatalf("%s: soon note not in a tip", lang)
			}
		}
	}
}
