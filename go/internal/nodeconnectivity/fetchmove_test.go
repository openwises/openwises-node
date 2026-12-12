package connectivity

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// hostRT answers like f5Server but with another hostname in the bundle.
type hostRT struct {
	inner *f5Server
	host  string
}

func (h *hostRT) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := h.inner.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	raw, _ := io.ReadAll(resp.Body)
	return jsonResp(resp.StatusCode, strings.Replace(string(raw), f5Hostname(), h.host, 1)), nil
}

func TestFetchConnectorHostnameMove(t *testing.T) {
	creds, _, srv, _ := f5Base(t)
	f5Adopt(t, creds, f5Access2, (s3T0+300)*1000)
	setRecord(t, creds, func(rec *Record) { rec.Set("connector_hostname", f5Hostname()) })
	moved := MovedHostname(f5Hostname(), f5Zone)
	other := "ows" + strings.Repeat("b", 32) + "." + f5Zone
	if b, err := f5Transport(t, creds, &hostRT{srv, other}).FetchConnector(context.Background()); err == nil || b != nil {
		t.Fatalf("unrelated ows name accepted: %+v", b)
	}
	b, err := f5Transport(t, creds, &hostRT{srv, moved}).FetchConnector(context.Background())
	if err != nil || b == nil || b.Hostname != moved {
		t.Fatalf("move fetch = %+v, %v", b, err)
	}
	if h, _ := readRecord(t, creds).Str("connector_hostname"); h != moved {
		t.Fatalf("connector_hostname = %q", h)
	}
	if b, err := f5Transport(t, creds, srv).FetchConnector(context.Background()); err == nil || b != nil {
		t.Fatal("move back accepted")
	}
}
