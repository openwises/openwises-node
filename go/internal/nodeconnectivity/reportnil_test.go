package connectivity

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type captureRT struct{ body string }

func (c *captureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != NetworkReportPath {
		return jsonResp(404, `{"error":"not_found"}`), nil
	}
	b, _ := io.ReadAll(r.Body)
	c.body = string(b)
	return jsonResp(200, `{"accepted":true,"sequence":1}`), nil
}

// A node without a global address (Docker Desktop on a Mac, a NAT-only
// VM) reports "addresses":[]; null was refused by the centre (400).
func TestReportNetworkNoAddressesSendsEmptyList(t *testing.T) {
	creds, _ := s3Creds(t)
	rt := &captureRT{}
	tr := newTestTransport(t, creds, rt)
	if _, err := tr.ReportNetwork(context.Background(), nil); err != nil {
		t.Fatalf("report: %v", err)
	}
	if !strings.Contains(rt.body, `"addresses":[]`) || strings.Contains(rt.body, "null") {
		t.Fatalf("body %s", rt.body)
	}
}
