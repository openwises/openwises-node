package instanceweb

import (
	"testing"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/usersdata"
)

func TestWireErrMapping(t *testing.T) {
	if e, ok := wireErr(&gateway.Error{Msg: "boom"}).(*I18nError); !ok || e.Kind != "GatewayError" || e.Template != "boom" {
		t.Fatalf("gateway error: %#v", e)
	}
	if !usrIsGatewayErr(wireErr(&gateway.Error{Msg: "x"})) {
		t.Fatal("usrIsGatewayErr")
	}
	ue := wireErr(&usersdata.UserError{Template: "还有 {n} 个用户", Params: map[string]any{"n": 2}}).(*I18nError)
	if ue.Kind != "UserError" || ue.Error() != "还有 2 个用户" {
		t.Fatalf("user error: %#v %q", ue, ue.Error())
	}
	if ModproxyAddrFromEnv(func(k string) string { return map[string]string{"MODPROXY_HOST": "172.17.0.1"}[k] }) != "172.17.0.1:3426" {
		t.Fatal("modproxy addr")
	}
}
