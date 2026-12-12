package modproxy

import "testing"

func TestGatewayBusyMessagePassesThrough(t *testing.T) {
	busy := `{"error":{"message":"节点当前繁忙，额度将在 16:00（UTC+7）恢复。The node is busy; capacity returns at 16:00 (UTC+7).","type":"rate_limit_error"}}`
	if !gatewayBusyMessage(busy) || !gatewayBusyMessage("自用额度已到上限 Owner use paused: the rest is kept for paid seats until 16:00") {
		t.Fatal("own busy message not recognised")
	}
	for _, other := range []string{`{"error":{"message":"Rate limit reached for gpt-6 on api.openai.com"}}`, "", "Too Many Requests"} {
		if gatewayBusyMessage(other) {
			t.Fatal("other 429 passed through", other)
		}
	}
}
