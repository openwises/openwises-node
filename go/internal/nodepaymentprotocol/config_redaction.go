package paymentprotocol

import "encoding/json"

func (c Config) publicSummary() map[string]bool {
	present := func(name string) bool { v, ok := c.get(name).(string); return ok && v != "" }
	flag := func(name string) bool { v, _ := c.get(name).(bool); return v }
	return map[string]bool{"api_set": present("api_key"), "webhook_set": present("webhook_secret"),
		"account_set": present("connected_account"), "profile_set": present("merchant_profile"),
		"enabled": flag("enabled"), "test": flag("test"), "operator_collection_enabled": flag("operator_collection_enabled")}
}

// Formatting is deliberately a presence summary; private credential values stay
// available only to the existing bound protocol operations, never debug output.
func (c Config) String() string {
	b, _ := json.Marshal(c.publicSummary())
	return "paymentprotocol.Config" + string(b)
}
func (c Config) GoString() string             { return c.String() }
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.publicSummary()) }
