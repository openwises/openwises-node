package hub

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/connectivity"
)

func brandWireTransport(t *testing.T, handler http.HandlerFunc) (*HTTPSProofTransport, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	tr := &HTTPSProofTransport{Zone: "openwises.com", Enabled: true,
		Resolver: func(string, time.Time) ([]string, error) { return []string{"8.8.8.8"}, nil },
		Dial: func(_ string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("tcp", addr, timeout)
		},
		TLSConfig: &tls.Config{InsecureSkipVerify: true}}
	return tr, &paths
}

func TestBrandWireProofNewPathFirst(t *testing.T) {
	tr, paths := brandWireTransport(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"proof":"a.b.c"}`))
	})
	got, err := tr.Fetch("nxx0123456789abcdef0123456789abcdef.openwises.com", "challenge=x&generation=1")
	if err != nil || got != "a.b.c" {
		t.Fatalf("got %v %v", got, err)
	}
	if len(*paths) != 1 || (*paths)[0] != connectivity.InstanceProofPath {
		t.Fatalf("paths %v", *paths)
	}
}

func TestBrandWireProofNoLegacyPath(t *testing.T) {
	tr, paths := brandWireTransport(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		w.Write([]byte(`{"error":"not_found"}`))
	})
	if _, err := tr.Fetch("nxx0123456789abcdef0123456789abcdef.openwises.com", "challenge=x&generation=1"); err == nil {
		t.Fatal("404 accepted")
	}
	if len(*paths) != 1 || (*paths)[0] != connectivity.InstanceProofPath {
		t.Fatalf("paths %v", *paths)
	}
}

func TestBrandWireProofNoFallbackOnOtherErrors(t *testing.T) {
	tr, paths := brandWireTransport(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	})
	if _, err := tr.Fetch("nxx0123456789abcdef0123456789abcdef.openwises.com", "challenge=x&generation=1"); err == nil {
		t.Fatal("500 accepted")
	}
	if len(*paths) != 1 {
		t.Fatalf("paths %v", *paths)
	}
}
