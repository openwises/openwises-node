package instanceweb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errDeskQSL = errors.New("bad query string")

// deskParseQSL mirrors urllib.parse.parse_qsl(qs, keep_blank_values=True,
// strict_parsing=strict, max_num_fields=maxFields (<0: none),
// errors="strict" if strictUTF8 else "replace") with separator "&".
func deskParseQSL(qs string, strict bool, maxFields int, strictUTF8 bool) ([][2]string, error) {
	if qs == "" {
		return nil, nil
	}
	if maxFields >= 0 && 1+strings.Count(qs, "&") > maxFields {
		return nil, errDeskQSL
	}
	var out [][2]string
	for _, nv := range strings.Split(qs, "&") {
		if nv == "" && !strict {
			continue
		}
		name, value, has := strings.Cut(nv, "=")
		if !has && strict {
			return nil, errDeskQSL
		}
		n, err := deskUnquotePlus(name, strictUTF8)
		if err != nil {
			return nil, err
		}
		v, err := deskUnquotePlus(value, strictUTF8)
		if err != nil {
			return nil, err
		}
		out = append(out, [2]string{n, v})
	}
	return out, nil
}

// deskUnquotePlus mirrors urllib.parse.unquote_plus; strict reports
// invalid UTF-8 escapes (errors="strict") instead of replacing them.
func deskUnquotePlus(s string, strict bool) (string, error) {
	s = strings.ReplaceAll(s, "+", " ")
	if !strict {
		return pyUnquote(s), nil
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	if !utf8.Valid(out) {
		return "", errDeskQSL
	}
	return string(out), nil
}

// ---------- FastAPI UUID path parameters ----------

// deskPathUUID mirrors FastAPI's `device_id: UUID` path parameter
// (pydantic-core / Rust uuid crate parsing): the canonical lowercase
// form, or the 422 response with the exact uuid_parsing message.
func deskPathUUID(raw string) (string, *response) {
	if u, ok := deskUUIDParse(raw); ok {
		return u, nil
	}
	msg := deskUUIDError(raw)
	ctx := NewOMap()
	ctx.Set("error", msg)
	e := NewOMap()
	e.Set("type", "uuid_parsing")
	e.Set("loc", []any{"path", "device_id"})
	e.Set("msg", "Input should be a valid UUID, "+msg)
	e.Set("input", raw)
	e.Set("ctx", ctx)
	body := NewOMap()
	body.Set("detail", []any{e})
	return "", jsonResponse(422, body)
}

func deskUUIDParse(s string) (string, bool) {
	var hexs string
	switch {
	case len(s) == 32:
		hexs = s
	case len(s) == 36:
		hexs = deskHyphenated(s)
	case len(s) == 38 && s[0] == '{' && s[37] == '}':
		hexs = deskHyphenated(s[1:37])
	case len(s) == 45 && strings.HasPrefix(s, "urn:uuid:"):
		hexs = deskHyphenated(s[9:])
	}
	if len(hexs) != 32 {
		return "", false
	}
	for i := 0; i < 32; i++ {
		if !isHex(hexs[i]) {
			return "", false
		}
	}
	h := strings.ToLower(hexs)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], true
}

func deskHyphenated(s string) string {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ""
	}
	return s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
}

// deskUUIDError mirrors uuid::InvalidUuid::into_err's Display text.
func deskUUIDError(input string) string {
	uuidStr, offset, simple := input, 0, true
	switch {
	case len(input) >= 2 && input[0] == '{' && input[len(input)-1] == '}':
		uuidStr, offset, simple = input[1:len(input)-1], 1, false
	case strings.HasPrefix(input, "urn:uuid:"):
		uuidStr, offset, simple = input[9:], 9, false
	}
	hyphens := 0
	var bounds [4]int
	for idx, r := range uuidStr {
		switch {
		case r >= utf8.RuneSelf:
			return fmt.Sprintf("invalid character: found `%c` at %d", r, idx+offset)
		case r == '-':
			if hyphens < 4 {
				bounds[hyphens] = idx
			}
			hyphens++
		case !isHex(byte(r)):
			return fmt.Sprintf("invalid character: found `%c` at %d", r, idx+offset)
		}
	}
	if hyphens == 0 && simple {
		return fmt.Sprintf("invalid length: found %d", len(input))
	}
	if hyphens != 4 {
		return fmt.Sprintf("invalid group count: expected 5, found %d", hyphens+1)
	}
	starts := [5]int{0, 9, 14, 19, 24}
	lens := [5]int{8, 4, 4, 4, 12}
	for i := 0; i < 4; i++ {
		if bounds[i] != starts[i+1]-1 {
			return fmt.Sprintf("invalid group length in group %d: expected %d, found %d", i, lens[i], bounds[i]-starts[i])
		}
	}
	return fmt.Sprintf("invalid group length in group 4: expected 12, found %d", len(input)-starts[4])
}

// ---------- chat payload (desktop_resources.chat_payload) ----------

var deskChatKeys = map[string]bool{"model": true, "messages": true, "stream": true, "max_tokens": true, "temperature": true}

// deskChatPayload validates the native chat body exactly like
// chat_payload: strict JSON (no duplicate keys, no NaN/Infinity), a fixed
// field set, and bounded model/messages/options. Every failure is
// invalid_request.
func deskChatPayload(raw []byte) (*OMap, error) {
	bad := deskPairingErr("invalid_request", 400)
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // json.loads(bytes) decodes utf-8-sig
	if !utf8.Valid(raw) || deskLoneSurrogate(raw) {
		return nil, bad
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := deskStrictValue(dec)
	if err != nil {
		return nil, bad
	}
	if _, err := dec.Token(); err == nil {
		return nil, bad
	}
	data, ok := v.(*OMap)
	if !ok {
		return nil, bad
	}
	for _, k := range data.Keys() {
		if !deskChatKeys[k] {
			return nil, bad
		}
	}
	model, ok := data.Value("model").(string)
	if !ok || strings.TrimSpace(model) == "" || utf8.RuneCountInString(model) > 256 {
		return nil, bad
	}
	for _, r := range model {
		if r < 32 || r == 127 {
			return nil, bad
		}
	}
	messages, ok := data.Value("messages").([]any)
	if !ok || len(messages) < 1 || len(messages) > 128 {
		return nil, bad
	}
	for _, m := range messages {
		mm, ok := m.(*OMap)
		if !ok || mm.Len() != 2 {
			return nil, bad
		}
		role, rok := mm.Value("role").(string)
		content, cok := mm.Value("content").(string)
		if _, has := mm.Get("role"); !has {
			return nil, bad
		}
		if !rok || (role != "system" && role != "user" && role != "assistant") || !cok ||
			utf8.RuneCountInString(content) > 65536 {
			return nil, bad
		}
	}
	if v, ok := data.Get("stream"); ok {
		if _, isBool := v.(bool); !isBool {
			return nil, bad
		}
	}
	if v, ok := data.Get("max_tokens"); ok {
		n, isInt := v.(int64)
		if !isInt || n < 1 || n > 32768 {
			return nil, bad
		}
	}
	if v, ok := data.Get("temperature"); ok {
		var f float64
		switch x := v.(type) {
		case int64:
			f = float64(x)
		case float64:
			f = x
		default:
			return nil, bad
		}
		if math.IsInf(f, 0) || math.IsNaN(f) || f < 0 || f > 2 {
			return nil, bad
		}
	}
	return data, nil
}

// deskLoneSurrogate reports a \uD800-\uDFFF escape that json.loads would
// decode to a lone surrogate (a high escape directly followed by a low
// escape combines into one character).
func deskLoneSurrogate(raw []byte) bool {
	hex4 := func(i int) (int, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 32)
		return int(n), err == nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			continue
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		c, ok := hex4(i)
		if !ok {
			i++
			continue
		}
		switch {
		case c >= 0xD800 && c <= 0xDBFF:
			if lo, ok := hex4(i + 6); ok && lo >= 0xDC00 && lo <= 0xDFFF {
				i += 11
				continue
			}
			return true
		case c >= 0xDC00 && c <= 0xDFFF:
			return true
		}
		i += 5
	}
	return false
}

// deskStrictValue decodes one JSON value keeping key order (objects are
// *OMap), rejecting duplicate keys; integers are int64 (out-of-range
// integers are rejected: no accepted field can hold one), other numbers
// float64 (an overflow is an error, i.e. not finite).
func deskStrictValue(d *json.Decoder) (any, error) {
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := NewOMap()
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errDeskQSL
				}
				if _, dup := m.Get(k); dup {
					return nil, errDeskQSL
				}
				v, err := deskStrictValue(d)
				if err != nil {
					return nil, err
				}
				m.Set(k, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return m, nil
		case '[':
			out := []any{}
			for d.More() {
				v, err := deskStrictValue(d)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return out, nil
		}
	case json.Number:
		s := string(t)
		if !strings.ContainsAny(s, ".eE") {
			return strconv.ParseInt(s, 10, 64)
		}
		return strconv.ParseFloat(s, 64)
	case string, bool, nil:
		return t, nil
	}
	return nil, errDeskQSL
}
