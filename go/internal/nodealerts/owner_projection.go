package nodealerts

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Names are optional, user-editable labels. Apply the existing customer
// profile's 40-rune contract on read as well, so an old malformed value
// cannot enlarge an IPC frame or replace an account identifier.
func safeOwnerDisplayName(value string) string {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 40 {
		return ""
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ""
		}
	}
	return value
}

func ownerDisplayNameFromMap(m map[string]any, dst *string) bool {
	value, ok := m["owner_display_name"].(string)
	if !ok || value != safeOwnerDisplayName(value) {
		return false
	}
	*dst = value
	return true
}

// Leave headroom for the configuration channel's fixed response envelope
// inside its 64-KiB frame. Preserve the total and the newest prefix when
// names or other labels make the ordinary 100-row page too large.
const listResponseBytes = 60 * 1024

func listResponse(key string, list []any, total int64) (map[string]any, error) {
	out := map[string]any{key: list, "total": total}
	for {
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, errRequest
		}
		if len(raw) <= listResponseBytes {
			return out, nil
		}
		if len(list) == 0 {
			return nil, errRequest
		}
		list = list[:len(list)-1]
		out[key] = list
	}
}
