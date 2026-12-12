package affiliate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPayoutTransportDoesNotReplayRedirectedMoneyPost(t *testing.T) {
	var source, target atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			target.Add(1)
			w.Write([]byte(`{}`))
			return
		}
		source.Add(1)
		w.Header().Set("Location", "/target")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, err := httpJSON("POST", srv.URL+"/money", nil, []byte(`{}`)); err == nil {
		t.Fatal("redirect must remain an unverified error")
	}
	if source.Load() != 1 || target.Load() != 0 {
		t.Fatal("money POST followed a redirect", source.Load(), target.Load())
	}
}

func TestPayoutTransportBoundsResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":"` + strings.Repeat("x", 1<<20) + `"}`))
	}))
	defer srv.Close()
	if _, err := httpJSON("GET", srv.URL, nil, nil); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatal("oversized provider response accepted", err)
	}
}
