package aiaccess

import (
	"errors"
	"unicode/utf8"
)

// ---------------- fnmatchcase (Python 3.13.5 fnmatch._translate) ----------------

type matcher struct {
	kind  int // 0 literal, 1 any (?), 2 star, 3 class, 4 never
	lit   rune
	neg   bool
	items []rng
}

var errPattern = errors.New("aiaccess: pattern error")

// sreClass parses a translated class body (the text between [ and ]) with the
// sre class rules used by re.compile: leading ^ negates, a first ] is literal,
// backslash escapes the next character, x-y is a range (lo > hi is an error).
func sreClass(stuff []rune) (matcher, error) {
	m := matcher{kind: 3}
	src := append(append([]rune(nil), stuff...), ']')
	i := 0
	if i < len(src) && src[i] == '^' {
		m.neg = true
		i++
	}
	start := i
	get := func() (rune, bool, bool) { // value, escaped, ok
		if i >= len(src) {
			return 0, false, false
		}
		c := src[i]
		i++
		if c == '\\' {
			if i >= len(src) {
				return 0, false, false
			}
			c = src[i]
			i++
			return c, true, true
		}
		return c, false, true
	}
	for {
		pos := i
		c, esc, ok := get()
		if !ok {
			return m, errPattern
		}
		if c == ']' && !esc && pos != start {
			return m, nil
		}
		if i < len(src) && src[i] == '-' {
			i++
			d, desc, ok := get()
			if !ok {
				return m, errPattern
			}
			if d == ']' && !desc {
				m.items = append(m.items, rng{c, c}, rng{'-', '-'})
				return m, nil
			}
			if c > d {
				return m, errPattern
			}
			m.items = append(m.items, rng{c, d})
			continue
		}
		m.items = append(m.items, rng{c, c})
	}
}

func hasSetOp(r rune) bool { return r == '&' || r == '~' || r == '|' }

// translate ports fnmatch._translate into matchers.
func translate(pat []rune) ([]matcher, error) {
	var res []matcher
	i, n := 0, len(pat)
	for i < n {
		c := pat[i]
		i++
		switch c {
		case '*':
			if len(res) == 0 || res[len(res)-1].kind != 2 {
				res = append(res, matcher{kind: 2})
			}
		case '?':
			res = append(res, matcher{kind: 1})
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
				res = append(res, matcher{kind: 0, lit: '['})
				continue
			}
			raw := pat[i:j]
			var stuff []rune
			hasDash := false
			for _, r := range raw {
				if r == '-' {
					hasDash = true
				}
			}
			esc := func(s []rune, dash bool) []rune {
				var out []rune
				for _, r := range s {
					if r == '\\' || (dash && r == '-') {
						out = append(out, '\\')
					}
					out = append(out, r)
				}
				return out
			}
			if !hasDash {
				stuff = esc(raw, false)
			} else {
				var chunks [][]rune
				k := i + 1
				if pat[i] == '!' {
					k = i + 2
				}
				for {
					f := -1
					for x := k; x < j; x++ {
						if pat[x] == '-' {
							f = x
							break
						}
					}
					if f < 0 {
						break
					}
					chunks = append(chunks, append([]rune(nil), pat[i:f]...))
					i = f + 1
					k = f + 3
				}
				if i < j {
					chunks = append(chunks, append([]rune(nil), pat[i:j]...))
				} else {
					if len(chunks) == 0 {
						return nil, errPattern // chunks[-1] IndexError
					}
					chunks[len(chunks)-1] = append(chunks[len(chunks)-1], '-')
				}
				for k := len(chunks) - 1; k > 0; k-- {
					a, b := chunks[k-1], chunks[k]
					if len(a) == 0 || len(b) == 0 {
						return nil, errPattern // IndexError in the source
					}
					if a[len(a)-1] > b[0] {
						merged := append(append([]rune(nil), a[:len(a)-1]...), b[1:]...)
						chunks[k-1] = merged
						chunks = append(chunks[:k], chunks[k+1:]...)
					}
				}
				for x, ch := range chunks {
					if x > 0 {
						stuff = append(stuff, '-')
					}
					stuff = append(stuff, esc(ch, true)...)
				}
			}
			var withOps []rune
			for _, r := range stuff {
				if hasSetOp(r) {
					withOps = append(withOps, '\\')
				}
				withOps = append(withOps, r)
			}
			stuff = withOps
			i = j + 1
			switch {
			case len(stuff) == 0:
				res = append(res, matcher{kind: 4})
			case len(stuff) == 1 && stuff[0] == '!':
				res = append(res, matcher{kind: 1})
			default:
				if stuff[0] == '!' {
					stuff = append([]rune{'^'}, stuff[1:]...)
				} else if stuff[0] == '^' || stuff[0] == '[' {
					stuff = append([]rune{'\\'}, stuff...)
				}
				m, err := sreClass(stuff)
				if err != nil {
					return nil, err
				}
				res = append(res, m)
			}
		default:
			res = append(res, matcher{kind: 0, lit: c})
		}
	}
	return res, nil
}

func (m matcher) one(r rune) bool {
	switch m.kind {
	case 0:
		return r == m.lit
	case 1:
		return true
	case 3:
		in := false
		for _, it := range m.items {
			if r >= it.lo && r <= it.hi {
				in = true
				break
			}
		}
		return in != m.neg
	}
	return false
}

// FnmatchCase is fnmatch.fnmatchcase(name, pattern) (Python 3.13
// fnmatch._translate + sre class rules): case-sensitive, whole code points,
// DOTALL. A pattern the source cannot compile returns errPattern
// (model_allowed maps any exception to AccessUnavailable).
func FnmatchCase(name, pattern string) (bool, error) {
	if !utf8.ValidString(name) || !utf8.ValidString(pattern) {
		return false, errPattern
	}
	ms, err := translate([]rune(pattern))
	if err != nil {
		return false, err
	}
	s := []rune(name)
	// classic iterative glob match with single-rune matchers and stars
	si, mi, starM, starS := 0, 0, -1, 0
	for si < len(s) {
		if mi < len(ms) && ms[mi].kind == 2 {
			starM, starS = mi, si
			mi++
			continue
		}
		if mi < len(ms) && ms[mi].one(s[si]) {
			si++
			mi++
			continue
		}
		if starM >= 0 {
			starS++
			si, mi = starS, starM+1
			continue
		}
		return false, nil
	}
	for mi < len(ms) && ms[mi].kind == 2 {
		mi++
	}
	return mi == len(ms), nil
}
