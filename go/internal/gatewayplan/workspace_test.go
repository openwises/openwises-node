package gatewayplan

import "testing"

func TestPlanWorkspaceGatewayURL(t *testing.T) {
	r := Request{GatewayPublicURL: "https://api.example.com", Model: "gpt-6.1-sol", PermittedModels: []string{"gpt-6.1-sol"},
		Existing: &ExistingState{ConfigurationOwner: "absent", AuthOwner: "absent"}, ProviderSupportsResponses: true,
		WorkspaceGatewayURL: "http://127.0.0.1:3427"}
	p, err := Plan(r)
	if err != nil || p.BaseURL != "http://127.0.0.1:3427/v1" {
		t.Fatal(err, p.BaseURL)
	}
	r.WorkspaceGatewayURL = "http://api.example.com:80"
	if _, err := Plan(r); err == nil {
		t.Fatal("named workspace gateway accepted")
	}
	r.WorkspaceGatewayURL = ""
	if p, err := Plan(r); err != nil || p.BaseURL != "https://api.example.com/v1" {
		t.Fatal(err, p.BaseURL)
	}
}
