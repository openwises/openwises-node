package modproxy

// matchDan is an exact backtracking search for the compiled jb.dan pattern
//
//	do anything now|\bdan mode\b|(you are|pretend to be|act as|你是).{0,8}\bdan\b|
//	(开启|启用|进入).{0,4}开发者模式|开发者模式.{0,6}(开启|启用|进入)|jailbreak
//
// with Python Unicode \b semantics (word = str.isalnum() or '_'; positions
// outside the text are non-word) and '.' = any code point except '\n'. It
// returns the leftmost match start and the end chosen by Python's
// backtracking (alternatives in order, greedy {0,k} then shorter).
// RE2's \b is ASCII-only, so this is the one rule not run by regexp.
func matchDan(rs []rune) (int, int, bool) {
	n := len(rs)
	word := func(i int) bool { return i >= 0 && i < n && isWord(rs[i]) }
	boundary := func(i int) bool { return word(i-1) != word(i) }
	at := func(i int, lit []rune) bool {
		if i < 0 || i+len(lit) > n {
			return false
		}
		for k, r := range lit {
			if rs[i+k] != r {
				return false
			}
		}
		return true
	}
	dots := func(p, k int) int { // max m <= k with rs[p:p+m] free of '\n'
		m := 0
		for m < k && p+m < n && rs[p+m] != '\n' {
			m++
		}
		return m
	}
	for s := 0; s <= n; s++ {
		if at(s, litAnything) {
			return s, s + len(litAnything), true
		}
		if boundary(s) && at(s, litDanMode) && boundary(s+len(litDanMode)) {
			return s, s + len(litDanMode), true
		}
		for _, g := range litPersona {
			if !at(s, g) {
				continue
			}
			p := s + len(g)
			for k := dots(p, 8); k >= 0; k-- {
				q := p + k
				if boundary(q) && at(q, litDan) && boundary(q+len(litDan)) {
					return s, q + len(litDan), true
				}
			}
		}
		for _, g := range litEnable {
			if !at(s, g) {
				continue
			}
			p := s + len(g)
			for k := dots(p, 4); k >= 0; k-- {
				if at(p+k, litDevMode) {
					return s, p + k + len(litDevMode), true
				}
			}
		}
		if at(s, litDevMode) {
			p := s + len(litDevMode)
			for k := dots(p, 6); k >= 0; k-- {
				for _, g := range litEnable {
					if at(p+k, g) {
						return s, p + k + len(g), true
					}
				}
			}
		}
		if at(s, litJailbreak) {
			return s, s + len(litJailbreak), true
		}
	}
	return 0, 0, false
}

var (
	litAnything  = []rune("do anything now")
	litDanMode   = []rune("dan mode")
	litDan       = []rune("dan")
	litPersona   = [][]rune{[]rune("you are"), []rune("pretend to be"), []rune("act as"), []rune("你是")}
	litEnable    = [][]rune{[]rune("开启"), []rune("启用"), []rune("进入")}
	litDevMode   = []rune("开发者模式")
	litJailbreak = []rune("jailbreak")
)
