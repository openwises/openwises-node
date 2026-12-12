package instanceweb

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The pending-pairing cookie was renamed on 2026-11-11; the old name is
// still read for one release, the new one wins when both are present.
func TestDeskPendingCookieRename(t *testing.T) {
	r := httptest.NewRequest("GET", "/portal", nil)
	if name, _ := deskPendingCookieValue(r); name != "" {
		t.Fatal(name)
	}
	r.AddCookie(&http.Cookie{Name: deskPendingCookieOld, Value: "old"})
	if name, v := deskPendingCookieValue(r); name != deskPendingCookieOld || v != "old" {
		t.Fatal(name, v)
	}
	r.AddCookie(&http.Cookie{Name: deskPendingCookie, Value: "new"})
	if name, v := deskPendingCookieValue(r); name != deskPendingCookie || v != "new" {
		t.Fatal(name, v)
	}
}
