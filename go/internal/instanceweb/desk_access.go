package instanceweb

import (
	"context"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"
	"sync"

	"openwises/platform/internal/nodeidentity"
)

// Port of the ai_access checks PlatformBackend.credential relies on
// (assert_current_key, model_allowed, validate_model): one fresh
// account/plan/key snapshot authorizes the stored key and the requested
// model on every request.

var (
	errDeskAccessDenied = errors.New("AI access is not allowed.")
	errDeskModelDenied  = errors.New("AI access is not allowed (model).")
	// errDeskAccessUnavailable is AccessUnavailable / InvalidModel: the
	// resources router answers 503 service_unavailable.
	errDeskAccessUnavailable = errors.New("AI access verification is temporarily unavailable.")
)

// deskCredential mirrors PlatformBackend.credential.
func (a *App) deskCredential(ctx context.Context, value *identity.Authorized, model *string) (string, error) {
	row, err := a.Store.Row(ctx, "SELECT secret_enc FROM gateway_keys WHERE user_id=?", value.UserID)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", errDeskAccessDenied
	}
	secret, err := a.deskDecrypt(row["secret_enc"])
	if err != nil {
		return "", err
	}
	if err := a.deskAssertCurrentKey(ctx, value.UserID, secret, model); err != nil {
		return "", err
	}
	return secret, nil
}

func (a *App) deskDecrypt(v any) (string, error) {
	switch b := v.(type) {
	case []byte:
		return a.Store.Decrypt(b)
	case string:
		return a.Store.Decrypt([]byte(b))
	}
	return "", errors.New("secret_enc is not a blob")
}

// deskAssertCurrentKey mirrors ai_access.assert_current_key.
func (a *App) deskAssertCurrentKey(ctx context.Context, userID any, presented string, model *string) error {
	if presented == "" {
		return errDeskAccessDenied
	}
	uid, ok := userID.(int64)
	if !ok || uid <= 0 {
		return errDeskAccessDenied // _read -> None -> account_missing
	}
	row, err := a.Store.Row(ctx, "SELECT u.id AS user_id,u.status,u.expires_at,u.ugroup,u.plan_id,"+
		" p.id AS resolved_plan_id,p.models,u.concurrency AS user_concurrency,"+
		" p.concurrency AS plan_concurrency,"+
		" CASE WHEN g.key_id IS NOT NULL AND length(trim(g.key_id))>0"+
		" AND length(g.secret_enc)>0 THEN 1 ELSE 0 END AS key_present, g.secret_enc"+
		" FROM users u LEFT JOIN plans p ON p.id=u.plan_id"+
		" LEFT JOIN gateway_keys g ON g.user_id=u.id WHERE u.id=?", uid)
	if err != nil {
		return errDeskAccessUnavailable
	}
	if row == nil {
		return errDeskAccessDenied
	}
	expires, hasExpiry := row["expires_at"].(int64)
	if row["expires_at"] != nil && !hasExpiry {
		return errDeskAccessUnavailable
	}
	for _, c := range []string{"user_concurrency", "plan_concurrency"} {
		if v := row[c]; v != nil {
			n, ok := v.(int64)
			if !ok || n < 0 {
				return errDeskAccessUnavailable
			}
			if n > 0 {
				break
			}
		}
	}
	switch {
	case pyStr(row["status"]) != "active" || row["status"] == nil,
		!hasExpiry || expires <= a.nowUnix(),
		row["resolved_plan_id"] == nil,
		!truthy(row["key_present"]):
		return errDeskAccessDenied
	}
	current, err := a.deskDecrypt(row["secret_enc"])
	if err != nil || current == "" {
		return errDeskAccessUnavailable
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(presented)) != 1 {
		return errDeskAccessDenied
	}
	if model != nil {
		allowed, err := deskModelAllowed(row["models"], *model)
		if err != nil {
			return err
		}
		if !allowed {
			return errDeskModelDenied
		}
	}
	return nil
}

// deskValidModel mirrors ai_access.validate_model.
func deskValidModel(model string) bool {
	if strings.TrimSpace(model) == "" {
		return false
	}
	for _, r := range model {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

// deskModelAllowed mirrors ai_access.model_allowed(plan, model): the plan's
// whitespace-separated case-sensitive fnmatch patterns; empty means all.
func deskModelAllowed(models any, model string) (bool, error) {
	if !deskValidModel(model) {
		return false, errDeskAccessUnavailable // InvalidModel: 503 at the router
	}
	text, ok := models.(string)
	if !ok {
		return false, errDeskAccessUnavailable
	}
	patterns := strings.Fields(text)
	if len(patterns) == 0 {
		return true, nil
	}
	for _, p := range patterns {
		if deskFnmatch(model, p) {
			return true, nil
		}
	}
	return false, nil
}

var (
	deskFnmatchMu    sync.Mutex
	deskFnmatchCache = map[string]*regexp.Regexp{}
)

// deskFnmatch mirrors fnmatch.fnmatchcase (fnmatch.translate, CPython 3.13).
func deskFnmatch(name, pat string) bool {
	deskFnmatchMu.Lock()
	re, ok := deskFnmatchCache[pat]
	deskFnmatchMu.Unlock()
	if !ok {
		var err error
		re, err = regexp.Compile(`(?s)\A(?:` + deskTranslate(pat) + `)\z`)
		if err != nil {
			return false
		}
		deskFnmatchMu.Lock()
		deskFnmatchCache[pat] = re
		deskFnmatchMu.Unlock()
	}
	return re.MatchString(name)
}

var deskSetOps = regexp.MustCompile(`([&~|])`)

func deskTranslate(pattern string) string {
	pat := []rune(pattern)
	var b strings.Builder
	i, n := 0, len(pat)
	for i < n {
		c := pat[i]
		i++
		switch c {
		case '*':
			b.WriteString(".*")
			for i < n && pat[i] == '*' {
				i++
			}
		case '?':
			b.WriteString(".")
		case '[':
			j := i
			if j < n && pat[j] == '!' {
				j++
			}
			if j < n && pat[j] == ']' {
				j++
			}
			for j < n && pat[j] != ']' {
				j++
			}
			if j >= n {
				b.WriteString(`\[`)
				continue
			}
			var stuff string
			if !strings.ContainsRune(string(pat[i:j]), '-') {
				stuff = strings.ReplaceAll(string(pat[i:j]), `\`, `\\`)
			} else {
				var chunks []string
				k := i + 1
				if pat[i] == '!' {
					k = i + 2
				}
				for {
					idx := -1
					for x := k; x < j; x++ {
						if pat[x] == '-' {
							idx = x
							break
						}
					}
					if idx < 0 {
						break
					}
					chunks = append(chunks, string(pat[i:idx]))
					i = idx + 1
					k = idx + 3
				}
				if chunk := string(pat[i:j]); chunk != "" {
					chunks = append(chunks, chunk)
				} else {
					chunks[len(chunks)-1] += "-"
				}
				for k := len(chunks) - 1; k > 0; k-- {
					prev, cur := []rune(chunks[k-1]), []rune(chunks[k])
					if prev[len(prev)-1] > cur[0] {
						chunks[k-1] = string(prev[:len(prev)-1]) + string(cur[1:])
						chunks = append(chunks[:k], chunks[k+1:]...)
					}
				}
				parts := make([]string, len(chunks))
				for x, s := range chunks {
					parts[x] = strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "-", `\-`)
				}
				stuff = strings.Join(parts, "-")
			}
			stuff = deskSetOps.ReplaceAllString(stuff, `\$1`)
			i = j + 1
			switch {
			case stuff == "":
				b.WriteString(`[^\x00-\x{10FFFF}]`) // (?!): never match
			case stuff == "!":
				b.WriteString(".")
			default:
				if stuff[0] == '!' {
					stuff = "^" + stuff[1:]
				} else if stuff[0] == '^' || stuff[0] == '[' {
					stuff = `\` + stuff
				}
				b.WriteString("[" + stuff + "]")
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}
