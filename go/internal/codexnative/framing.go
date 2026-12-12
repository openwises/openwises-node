package codexnative

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

func readFrame(reader *bufio.Reader) ([]byte, error) {
	var frame []byte
	for {
		chunk, e := reader.ReadSlice('\n')
		if len(frame)+len(chunk) > MaxFrameBytes+1 {
			return nil, ErrProtocol
		}
		frame = append(frame, chunk...)
		if e == bufio.ErrBufferFull {
			continue
		}
		if e != nil {
			return nil, ErrTransport
		}
		frame = frame[:len(frame)-1]
		if len(frame) == 0 || !utf8.Valid(frame) {
			return nil, ErrProtocol
		}
		return frame, nil
	}
}

// Duplicate members/nonfinite/trailing JSON are rejected before interpreting
// protocol identity or versions; source json.loads last-wins is not relied on.
func strictJSON(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > MaxFrameBytes || !utf8.Valid(raw) {
		return nil, ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, e := jsonValue(d, 0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrProtocol
	}
	return v, nil
}
func jsonValue(d *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, ErrProtocol
	}
	t, e := d.Token()
	if e != nil {
		return nil, ErrProtocol
	}
	delimiter, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	switch delimiter {
	case '{':
		out := map[string]any{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return nil, ErrProtocol
			}
			key, ok := k.(string)
			if !ok {
				return nil, ErrProtocol
			}
			if _, exists := out[key]; exists {
				return nil, ErrProtocol
			}
			v, e := jsonValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			out[key] = v
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return nil, ErrProtocol
		}
		return out, nil
	case '[':
		out := make([]any, 0)
		for d.More() {
			v, e := jsonValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			out = append(out, v)
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return nil, ErrProtocol
		}
		return out, nil
	default:
		return nil, ErrProtocol
	}
}
func object(raw []byte) (map[string]any, error) {
	v, e := strictJSON(raw)
	if e != nil {
		return nil, e
	}
	out, ok := v.(map[string]any)
	if !ok {
		return nil, ErrProtocol
	}
	return out, nil
}
