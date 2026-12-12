package hubroutes

// #26 F1 S1 assembly-level TokenPath parser test (R1.4): a real
// httptest server over the real Runtime handler and a real
// InstanceService on synthetic SQLite. Garbage proofs are used, so a
// request that reaches the service fails proof verification
// (invalid_dpop_proof) while a request refused by the parser is
// invalid_request before the service.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestF1TokenPathRefreshParser(t *testing.T) {
	rt := &Runtime{
		Fallback: fallbackMarker(), Enabled: true, Service: testService(t),
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	srv := httptest.NewServer(rt)
	defer srv.Close()
	id43 := strings.Repeat("A", 42) + "_"
	rtok := `"refresh_token":"wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","client_id":"wisespi-instance-agent"`
	cases := []struct{ name, body, want string }{
		{"legacy_3_field", `{"grant_type":"refresh_token",` + rtok + `}`, `{"error":"invalid_dpop_proof"}`},
		{"optin_4_field", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + id43 + `"}`, `{"error":"invalid_dpop_proof"}`},
		{"optin_42_chars", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + id43[1:] + `"}`, `{"error":"invalid_request"}`},
		{"optin_44_chars", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + id43 + `A"}`, `{"error":"invalid_request"}`},
		{"optin_not_base64url", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + strings.Repeat("A", 42) + `+"}`, `{"error":"invalid_request"}`},
		{"optin_padded", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + strings.Repeat("A", 42) + `="}`, `{"error":"invalid_request"}`},
		{"optin_number", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":1}`, `{"error":"invalid_request"}`},
		{"optin_null", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":null}`, `{"error":"invalid_request"}`},
		{"optin_empty", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":""}`, `{"error":"invalid_request"}`},
		{"extra_key_instead", `{"grant_type":"refresh_token",` + rtok + `,"rotation":"` + id43 + `"}`, `{"error":"invalid_request"}`},
		{"five_keys", `{"grant_type":"refresh_token",` + rtok + `,"rotation_id":"` + id43 + `","x":1}`, `{"error":"invalid_request"}`},
		{"missing_client_id", `{"grant_type":"refresh_token","refresh_token":"wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","rotation_id":"` + id43 + `"}`, `{"error":"invalid_request"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/instance/v1/token", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("DPoP", "proof-fixture")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 400 || string(raw) != tc.want {
				t.Fatalf("%s: %d %s, want 400 %s", tc.name, resp.StatusCode, raw, tc.want)
			}
		})
	}
}
