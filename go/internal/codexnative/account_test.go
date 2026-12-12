package codexnative

import (
	"context"
	"encoding/json"
	"testing"
)

func TestFixedAccountReadNoCredentialRefresh(t *testing.T) {
	c, _ := newProtocolPeer(t, func(p *protocolPeer) error {
		if e := p.initialize(); e != nil {
			return e
		}
		r, e := p.request("account/read")
		if e != nil {
			return e
		}
		params := r["params"].(map[string]any)
		if len(params) != 1 || params["refreshToken"] != false {
			t.Error("unsourced refresh or extra request field")
		}
		return p.reply(r["id"], `{"account":{"type":"apiKey"},"requiresOpenaiAuth":true}`)
	})
	ctx := context.Background()
	if e := c.Initialize(ctx); e != nil {
		t.Fatal(e)
	}
	result, e := c.ReadAccount(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var data map[string]any
	if json.Unmarshal(result.RawJSON(), &data) != nil || data["requiresOpenaiAuth"] != true {
		t.Fatal("native response not preserved")
	}
}
