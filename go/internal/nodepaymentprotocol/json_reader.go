package paymentprotocol

// ParseStrictObject parses data only. It does not verify a signature or confer
// any account, merchant or administrator authority. Callers enforce input bounds.
// Exact number lexemes and internal surrogate codepoints are retained.
func ParseStrictObject(raw []byte) (Object, error) {
	v, err := decodeJSON(raw, true)
	if err != nil {
		return nil, err
	}
	o, ok := v.(Object)
	if !ok {
		return nil, paymentError("Invalid callback JSON")
	}
	return o, nil
}
