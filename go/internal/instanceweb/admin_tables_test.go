package instanceweb

import (
	"regexp"
	"strings"
	"testing"
)

// Issue #36: the plans table is 10 columns (limits as token / $ pairs),
// Edit/Delete sit in the name cell so they never scroll out of view, every
// detail cell is labelled for the stacked phone layout, and the shell CSS
// keeps scrolling inside .table-wrap.
func TestAdminPlansTableFits(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	var body string
	for _, sc := range g.Scenarios {
		if sc.Name == "plans_zh" {
			body = sc.Body
		}
	}
	if body == "" {
		t.Fatal("plans_zh golden missing")
	}
	tbl := regexp.MustCompile(`(?s)<table class="grid plans-grid">.*?</table>`).FindString(body)
	if tbl == "" {
		t.Fatal("plans table lost class plans-grid")
	}
	if n := strings.Count(strings.SplitN(tbl, "</tr>", 2)[0], "<th"); n != 10 {
		t.Fatalf("header has %d columns, want 10", n)
	}
	rows := regexp.MustCompile(`(?s)<td class="plan-name">.*?</td>`).FindAllString(tbl, -1)
	if len(rows) == 0 {
		t.Fatal("no plan rows")
	}
	for _, r := range rows {
		if !strings.Contains(r, `<div class="plan-actions">`) || !strings.Contains(r, `href="/admin/plans?edit=`) || !strings.Contains(r, `/delete"`) {
			t.Fatalf("actions not in the name cell: %s", r)
		}
	}
	if strings.Count(tbl, "data-label=") != 9*len(rows) {
		t.Fatalf("want 9 labelled cells per row")
	}
	for _, rule := range []string{".table-wrap{max-width:100%}", "table.grid td{overflow-wrap:break-word}",
		"table.plans-grid .plan-models{", "@media (max-width:640px){\n  table.plans-grid,table.plans-grid tbody{display:block;width:100%}",
		".content table:not(.grid){display:block;max-width:100%;overflow-x:auto}", ".content .btn:not(table .btn){white-space:normal"} {
		if !strings.Contains(body, rule) {
			t.Errorf("shell CSS lacks %q", rule)
		}
	}
}
