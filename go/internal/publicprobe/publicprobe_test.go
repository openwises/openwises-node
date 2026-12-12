package publicprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOnlyPublicTargets(t *testing.T) {
	ok := []Target{{Kind: "edge", ID: "n1", Host: "ows1.openwises.com", Path: "/healthz"}, {Kind: "relay", ID: "r1", Host: "r1.example.net", Path: "/healthz", Query: "node=inst-1"}}
	ok = append(ok, Target{Kind: "relay", ID: "t", Host: "152.53.171.209", Path: "/healthz", Query: "node=t1", Test: true, Port: 8790})
	for _, x := range ok {
		if !x.Public() {
			t.Fatalf("refused %+v", x)
		}
	}
	bad := []Target{
		{Kind: "edge", Host: "10.0.0.1", Path: "/healthz"},
		{Kind: "edge", Host: "localhost", Path: "/healthz"},
		{Kind: "edge", Host: "box.local", Path: "/healthz"},
		{Kind: "edge", Host: "ows1.openwises.com", Path: "/market/channel"},
		{Kind: "relay", Host: "r1.example.net", Path: "/healthz", Query: "node=x&ticket=secret"},
		{Kind: "relay", Host: "r1.example.net", Path: "/healthz", Query: "seat=a"},
		{Kind: "user", Host: "ows1.openwises.com", Path: "/healthz"},
		{Kind: "relay", Host: "192.168.1.5", Path: "/healthz", Test: true, Port: 8790},
		{Kind: "relay", Host: "152.53.171.209", Path: "/healthz", Test: true, Port: 22},
	}
	for _, x := range bad {
		if x.Public() {
			t.Fatalf("accepted %+v", x)
		}
	}
}

func TestMeasureAggregates(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["target"] != "ows1.openwises.com" {
				t.Errorf("target sent: %v", body["target"])
			}
			_, _ = w.Write([]byte(`{"id":"m1","probesCount":3}`))
			return
		}
		if polls.Add(1) < 2 {
			_, _ = w.Write([]byte(`{"status":"in-progress","results":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"finished","results":[
		 {"result":{"status":"finished","statusCode":200,"timings":{"total":300,"tcp":80,"tls":90}}},
		 {"result":{"status":"finished","statusCode":200,"timings":{"total":500,"tcp":120,"tls":150}}},
		 {"result":{"status":"failed","timings":{"total":14999,"tcp":null}}}]}`))
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), API: srv.URL}
	st, err := c.Measure(context.Background(), Target{Kind: "edge", ID: "n1", Host: "ows1.openwises.com", Path: "/healthz"}, Group{"cn-cm", "China Mobile", 3})
	if err != nil {
		t.Fatal(err)
	}
	if st.N != 3 || st.Fail != 1 || st.HTTPp50 != 300 || st.HTTPp95 != 500 || st.TCPp50 != 80 {
		t.Fatalf("%+v", st)
	}
	if _, err := c.Measure(context.Background(), Target{Kind: "edge", Host: "10.1.1.1", Path: "/healthz"}, DefaultGroups[0]); err == nil || !strings.Contains(err.Error(), "public") {
		t.Fatal("private target sent")
	}
}
