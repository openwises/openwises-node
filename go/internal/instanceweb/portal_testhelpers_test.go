package instanceweb

// Shared portal test helpers (kept from the retired ide_sso_test.go).

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func portalUsersApp(t *testing.T) *App {
	t.Helper()
	a := publicOffersApp(t)
	a.Settings.IDEEnabled = true
	hash, _ := bcrypt.GenerateFromPassword([]byte("Synthetic-pass-1"), bcrypt.MinCost)
	for _, id := range []int{21, 22} {
		if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(?,?,'','active',1,9999999999,?,1)",
			id, "sso"+string(rune('a'+id-21)), string(hash)); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func sessCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func getWith(a *App, target string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "https://node.example.invalid"+target, nil)
	req.RemoteAddr = "testclient:50000"
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}
