package instanceweb

import (
	"fmt"
	"strconv"
	"strings"
	"text/template"
	"unicode/utf8"
)

// Template functions the usr_* templates need (none returns Safe):
//   - tokens:     web._fmt_tokens (the |tokens filter)
//   - length:     Jinja's |length
//   - urlencode:  Jinja's |urlencode for strings (quote(s, safe="/"))
//   - usr_slice:  Python code-point string slicing s[start:end]
//     (PRE rewrite of admin_usage.html's slices)
//   - usr_usage_meta: the namespace() counters of admin_usage.html
//     (users with snapshots, latest recorded_at)
//   - usr_none:   prints a SQL NULL column as Jinja prints Python None
func init() {
	templateFuncHooks = append(templateFuncHooks, func(r *Renderer, lang string) template.FuncMap {
		return template.FuncMap{
			"tokens":         usrFmtTokens,
			"length":         usrLength,
			"urlencode":      usrURLEncode,
			"usr_slice":      usrSlice,
			"usr_usage_meta": usrUsageMeta,
			"usr_none":       usrNone,
		}
	})
}

// usrFmtTokens mirrors web._fmt_tokens.
func usrFmtTokens(v any) string {
	if v == nil {
		return "不限"
	}
	f, ok := toFloatIf(v)
	if !ok {
		return pyStr(v)
	}
	if f >= trackOnlyTokens {
		return "不限"
	}
	for _, u := range []struct {
		unit string
		size float64
	}{{"B", 1e9}, {"M", 1e6}, {"K", 1e3}} {
		if f >= u.size {
			return strconv.FormatFloat(f/u.size, 'g', 4, 64) + u.unit
		}
	}
	return pyStr(v)
}

func usrLength(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 0
	case string:
		return int64(utf8.RuneCountInString(x))
	case Safe:
		return int64(utf8.RuneCountInString(string(x)))
	case []any:
		return int64(len(x))
	case []string:
		return int64(len(x))
	case map[string]any:
		return int64(len(x))
	case *OMap:
		return int64(x.Len())
	}
	panic(fmt.Sprintf("length: unsupported %T", v))
}

// usrURLEncode mirrors jinja2 url_quote(str): percent-encode UTF-8 bytes
// except A-Z a-z 0-9 _ . - ~ /.
func usrURLEncode(v any) string {
	s := pyStr(v)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-~/", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// usrSlice mirrors s[start:end] on code points (end nil = to the end).
func usrSlice(v, start, end any) string {
	r := []rune(pyStr(v))
	lo, _ := toInt64(start)
	hi := int64(len(r))
	if end != nil {
		hi, _ = toInt64(end)
	}
	if lo > int64(len(r)) {
		lo = int64(len(r))
	}
	if hi > int64(len(r)) {
		hi = int64(len(r))
	}
	if lo >= hi {
		return ""
	}
	return string(r[lo:hi])
}

// usrUsageMeta mirrors admin_usage.html's namespace(users=0, latest=0)
// loop over rows and latest[r.id].
func usrUsageMeta(rows, latest any) map[string]any {
	users := int64(0)
	var max any = int64(0)
	list, _ := rows.([]any)
	for _, row := range list {
		r, _ := row.(map[string]any)
		snaps, _ := at(latest, r["id"]).([]any)
		if len(snaps) == 0 {
			continue
		}
		users++
		for _, s := range snaps {
			rec := at(s, "recorded_at")
			if pyCmp(rec, max) > 0 {
				max = rec
			}
		}
	}
	return map[string]any{"users": users, "latest": max}
}

// usrNone renders nil as "None" (Jinja's str(None)); other values pass.
func usrNone(v any) any {
	if v == nil {
		return "None"
	}
	return v
}
