// Package claudesettings (Q41.e) is the pure Claude settings merge and
// verification status of 83c claude_config.py:124–164. It reads and writes no
// settings file, handles no real credential and launches nothing; a merged
// preview is not proof that any CLI or extension accepted it.
package claudesettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Source LayoutError messages.
var (
	ErrNotObjects        = errors.New("Settings and managed environment must be objects")
	ErrNativeEnv         = errors.New("Existing native environment is not an object")
	ErrExtensionEnvArray = errors.New("Existing extension environment is not an array")
	ErrExtensionEnvItem  = errors.New("Invalid existing extension environment")
)

// Declared strict typed errors (see the contract, D2 and D3).
var (
	ErrMalformedSettings = errors.New("claudesettings: existing settings are not a strict JSON text")
	ErrManagedEnv        = errors.New("claudesettings: managed environment has a duplicate or invalid name/value")
)

// Mode selects the native settings env object or the extension array.
type Mode int

const (
	ModeNative Mode = iota + 1
	ModeExtension
)

// EnvVar is one managed environment entry; order is significant.
type EnvVar struct{ Name, Value string }

const (
	keyEnv      = "env"
	keyExtEnv   = "claudeCode.environmentVariables"
	keyNoPrompt = "claudeCode.disableLoginPrompt"
	apiKey      = "ANTHROPIC_API_KEY"
	authToken   = "ANTHROPIC_AUTH_TOKEN"
)

type member struct {
	key string
	val []byte // compact JSON
}

// pyString encodes like Python json.dumps(ensure_ascii=False).
func pyString(s string) []byte {
	var b bytes.Buffer
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.Bytes()
}

func firstByte(raw []byte) byte {
	t := bytes.TrimLeft(raw, " \t\r\n")
	if len(t) == 0 {
		return 0
	}
	return t[0]
}

// strict reports whether raw is one UTF-8 RFC 8259 JSON value with no
// duplicate object keys at any depth.
func strict(raw []byte) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) || hasLoneSurrogateEscape(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Q41.e.R1: numbers stay json.Number so valid values outside float64
	// range (e.g. 1e309) are not rejected by the syntax walk.
	dec.UseNumber()
	type frame struct {
		obj   bool
		keys  map[string]struct{}
		isKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return len(stack) == 0
		}
		if err != nil {
			return false
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if top != nil && top.obj {
					top.isKey = true
				}
				stack = append(stack, &frame{obj: d == '{', keys: map[string]struct{}{}, isKey: true})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top != nil && top.obj {
			if top.isKey {
				k := tok.(string)
				if _, dup := top.keys[k]; dup {
					return false
				}
				top.keys[k] = struct{}{}
				top.isKey = false
			} else {
				top.isKey = true
			}
		}
	}
}

func hexRune(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}

// hasLoneSurrogateEscape reports a \uD800-\uDFFF escape in a JSON string that
// is not a high surrogate immediately followed by a low-surrogate escape.
// Q41.e.R1 / D3a: Python keeps such names and values; Go would silently map
// them to U+FFFD, so they are refused. raw is valid JSON.
func hasLoneSurrogateEscape(raw []byte) bool {
	in := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !in {
			in = c == '"'
			continue
		}
		switch c {
		case '"':
			in = false
		case '\\':
			if i+1 < len(raw) && raw[i+1] == 'u' {
				r, ok := hexRune(raw[i+2:])
				if ok && r >= 0xD800 && r <= 0xDFFF {
					if r <= 0xDBFF && i+7 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
						if r2, ok2 := hexRune(raw[i+8:]); ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
							i += 11
							continue
						}
					}
					return true
				}
				i += 5
				continue
			}
			i++
		}
	}
	return false
}

func compact(raw []byte) []byte {
	var b bytes.Buffer
	_ = json.Compact(&b, raw) // raw is already validated
	return b.Bytes()
}

// objectMembers returns the ordered members of a validated JSON object.
func objectMembers(raw []byte) []member {
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	var out []member
	for dec.More() {
		k, _ := dec.Token()
		var v json.RawMessage
		_ = dec.Decode(&v)
		out = append(out, member{key: k.(string), val: compact(v)})
	}
	return out
}

func arrayItems(raw []byte) [][]byte {
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	var out [][]byte
	for dec.More() {
		var v json.RawMessage
		_ = dec.Decode(&v)
		out = append(out, compact(v))
	}
	return out
}

func encodeObject(ms []member) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(pyString(m.key))
		b.WriteByte(':')
		b.Write(m.val)
	}
	b.WriteByte('}')
	return b.Bytes()
}

func find(ms []member, key string) int {
	for i, m := range ms {
		if m.key == key {
			return i
		}
	}
	return -1
}

// set replaces key in place or appends it (Python dict assignment order).
func set(ms []member, key string, val []byte) []member {
	if i := find(ms, key); i >= 0 {
		ms[i].val = val
		return ms
	}
	return append(ms, member{key: key, val: val})
}

func remove(ms []member, key string) []member {
	if i := find(ms, key); i >= 0 {
		return append(ms[:i:i], ms[i+1:]...)
	}
	return ms
}

// Merge is merge_settings(existing, managed, native=mode==ModeNative) on a JSON
// text. It returns compact JSON, or an error and no output. Inputs are not modified.
func Merge(existing []byte, managed []EnvVar, mode Mode) ([]byte, error) {
	if mode != ModeNative && mode != ModeExtension {
		return nil, errors.New("claudesettings: invalid mode")
	}
	names := make(map[string]bool, len(managed))
	for _, e := range managed {
		if names[e.Name] || !utf8.ValidString(e.Name) || !utf8.ValidString(e.Value) {
			return nil, ErrManagedEnv
		}
		names[e.Name] = true
	}
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	merged := objectMembers(existing)
	if mode == ModeNative {
		var env []member
		if i := find(merged, keyEnv); i >= 0 {
			if firstByte(merged[i].val) != '{' {
				return nil, ErrNativeEnv
			}
			env = objectMembers(merged[i].val)
		}
		if names[apiKey] {
			env = remove(env, authToken)
		}
		for _, e := range managed {
			env = set(env, e.Name, pyString(e.Value))
		}
		return encodeObject(set(merged, keyEnv, encodeObject(env))), nil
	}
	var previous [][]byte
	if i := find(merged, keyExtEnv); i >= 0 {
		if firstByte(merged[i].val) != '[' {
			return nil, ErrExtensionEnvArray
		}
		previous = arrayItems(merged[i].val)
	}
	drop := make(map[string]bool, len(names)+1)
	for n := range names {
		drop[n] = true
	}
	if names[apiKey] {
		drop[authToken] = true
	}
	kept := make([][]byte, 0, len(previous)+len(managed))
	itemNames := make([]string, len(previous))
	for i, item := range previous {
		if firstByte(item) != '{' {
			return nil, ErrExtensionEnvItem
		}
		ms := objectMembers(item)
		j := find(ms, "name")
		var name string
		if j < 0 || firstByte(ms[j].val) != '"' || json.Unmarshal(ms[j].val, &name) != nil {
			return nil, ErrExtensionEnvItem
		}
		itemNames[i] = name
	}
	for i, item := range previous {
		if !drop[itemNames[i]] {
			kept = append(kept, item)
		}
	}
	for _, e := range managed {
		kept = append(kept, encodeObject([]member{{"name", pyString(e.Name)}, {"value", pyString(e.Value)}}))
	}
	var arr bytes.Buffer
	arr.WriteByte('[')
	for i, k := range kept {
		if i > 0 {
			arr.WriteByte(',')
		}
		arr.Write(k)
	}
	arr.WriteByte(']')
	merged = set(merged, keyExtEnv, arr.Bytes())
	merged = set(merged, keyNoPrompt, []byte("true"))
	return encodeObject(merged), nil
}

// VerificationStatus is verification_status: CLI success can never establish
// extension acceptance.
func VerificationStatus(configured, cliAnswered, extensionConfigConfirmed, extensionAnswered bool) string {
	switch {
	case extensionConfigConfirmed && extensionAnswered:
		return "extension_verified"
	case extensionConfigConfirmed:
		return "extension_config_confirmed"
	case cliAnswered:
		return "cli_only"
	case configured:
		return "configured_only"
	}
	return "unverified"
}
