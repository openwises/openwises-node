// Package-level helpers in this file port Python 3.13.5
// email.utils.parseaddr(addr, strict=True) (string input only), including
// the email._parseaddr AddrlistClass/AddressList parser it relies on.
// Strings are processed as []rune to mirror Python's code-point indexing.
// Input is assumed to be valid UTF-8 (Python str values always are).

package instanceweb

import "strings"

const (
	admSpecials   = "()<>@,:;.\"[]"
	admLWS        = " \t"
	admCR         = "\r\n"
	admFWS        = admLWS + admCR
	admAtomEnds   = admSpecials + admLWS + admCR
	admPhraseEnds = "()<>@,:;\"[]" + admLWS + admCR // atomends without '.'
)

// admPair is one (realname, address) tuple.
type admPair struct {
	name, addr string
}

// admAddrlist mirrors email._parseaddr.AddrlistClass.
type admAddrlist struct {
	field       []rune
	pos         int
	commentlist []string
}

func admIn(r rune, set string) bool {
	return strings.ContainsRune(set, r)
}

// admIsPySpace reports whether r is whitespace per Python's str.isspace.
func admIsPySpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0d, r >= 0x1c && r <= 0x20:
		return true
	case r == 0x85, r == 0xa0, r == 0x1680:
		return true
	case r >= 0x2000 && r <= 0x200a:
		return true
	case r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// admPyStripEmpty reports whether Python's s.strip() would be empty.
func admPyStripEmpty(s string) bool {
	for _, r := range s {
		if !admIsPySpace(r) {
			return false
		}
	}
	return true
}

func (p *admAddrlist) more() bool { return p.pos < len(p.field) }

func (p *admAddrlist) cur() rune { return p.field[p.pos] }

func (p *admAddrlist) gotonext() string {
	var ws []rune
	for p.more() {
		c := p.cur()
		if admIn(c, admLWS+"\n\r") {
			if c != '\n' && c != '\r' {
				ws = append(ws, c)
			}
			p.pos++
		} else if c == '(' {
			p.commentlist = append(p.commentlist, p.getcomment())
		} else {
			break
		}
	}
	return string(ws)
}

func (p *admAddrlist) getaddrlist() []admPair {
	var result []admPair
	for p.more() {
		ad := p.getaddress()
		if len(ad) > 0 {
			result = append(result, ad...)
		} else {
			result = append(result, admPair{})
		}
	}
	return result
}

func (p *admAddrlist) getaddress() []admPair {
	p.commentlist = nil
	p.gotonext()

	oldpos := p.pos
	plist := p.getphraselist()

	p.gotonext()
	var returnlist []admPair

	switch {
	case !p.more():
		if len(plist) > 0 {
			returnlist = []admPair{{strings.Join(p.commentlist, " "), plist[0]}}
		}
	case admIn(p.cur(), ".@"):
		p.pos = oldpos
		// Python restores self.commentlist = oldcl, but oldcl is the same
		// list object that getphraselist appended to, so the comments
		// collected so far are kept: nothing to do here.
		addrspec := p.getaddrspec()
		returnlist = []admPair{{strings.Join(p.commentlist, " "), addrspec}}
	case p.cur() == ':':
		fieldlen := len(p.field)
		p.pos++
		for p.more() {
			p.gotonext()
			if p.pos < fieldlen && p.cur() == ';' {
				p.pos++
				break
			}
			returnlist = append(returnlist, p.getaddress()...)
		}
	case p.cur() == '<':
		routeaddr := p.getrouteaddr()
		if len(p.commentlist) > 0 {
			returnlist = []admPair{{strings.Join(plist, " ") + " (" +
				strings.Join(p.commentlist, " ") + ")", routeaddr}}
		} else {
			returnlist = []admPair{{strings.Join(plist, " "), routeaddr}}
		}
	default:
		if len(plist) > 0 {
			returnlist = []admPair{{strings.Join(p.commentlist, " "), plist[0]}}
		} else if admIn(p.cur(), admSpecials) {
			p.pos++
		}
	}

	p.gotonext()
	if p.more() && p.cur() == ',' {
		p.pos++
	}
	return returnlist
}

func (p *admAddrlist) getrouteaddr() string {
	if p.cur() != '<' {
		return ""
	}
	expectroute := false
	p.pos++
	p.gotonext()
	adlist := ""
	for p.more() {
		if expectroute {
			p.getdomain()
			expectroute = false
		} else if p.cur() == '>' {
			p.pos++
			break
		} else if p.cur() == '@' {
			p.pos++
			expectroute = true
		} else if p.cur() == ':' {
			p.pos++
		} else {
			adlist = p.getaddrspec()
			p.pos++
			break
		}
		p.gotonext()
	}
	return adlist
}

func (p *admAddrlist) getaddrspec() string {
	var aslist []string
	popWS := func() {
		if len(aslist) > 0 && admPyStripEmpty(aslist[len(aslist)-1]) {
			aslist = aslist[:len(aslist)-1]
		}
	}

	p.gotonext()
	for p.more() {
		preserveWS := true
		c := p.cur()
		if c == '.' {
			popWS()
			aslist = append(aslist, ".")
			p.pos++
			preserveWS = false
		} else if c == '"' {
			aslist = append(aslist, "\""+admQuote(p.getquote())+"\"")
		} else if admIn(c, admAtomEnds) {
			popWS()
			break
		} else {
			aslist = append(aslist, p.getatom(admAtomEnds))
		}
		ws := p.gotonext()
		if preserveWS && ws != "" {
			aslist = append(aslist, ws)
		}
	}

	if !p.more() || p.cur() != '@' {
		return strings.Join(aslist, "")
	}

	aslist = append(aslist, "@")
	p.pos++
	p.gotonext()
	domain := p.getdomain()
	if domain == "" {
		return ""
	}
	return strings.Join(aslist, "") + domain
}

func (p *admAddrlist) getdomain() string {
	var sdlist []string
	for p.more() {
		c := p.cur()
		switch {
		case admIn(c, admLWS):
			p.pos++
		case c == '(':
			p.commentlist = append(p.commentlist, p.getcomment())
		case c == '[':
			sdlist = append(sdlist, p.getdomainliteral())
		case c == '.':
			p.pos++
			sdlist = append(sdlist, ".")
		case c == '@':
			return ""
		case admIn(c, admAtomEnds):
			return strings.Join(sdlist, "")
		default:
			sdlist = append(sdlist, p.getatom(admAtomEnds))
		}
	}
	return strings.Join(sdlist, "")
}

func (p *admAddrlist) getdelimited(beginchar rune, endchars string, allowcomments bool) string {
	if p.cur() != beginchar {
		return ""
	}
	var sb strings.Builder
	quote := false
	p.pos++
	for p.more() {
		c := p.cur()
		if quote {
			sb.WriteRune(c)
			quote = false
		} else if admIn(c, endchars) {
			p.pos++
			break
		} else if allowcomments && c == '(' {
			sb.WriteString(p.getcomment())
			continue
		} else if c == '\\' {
			quote = true
		} else {
			sb.WriteRune(c)
		}
		p.pos++
	}
	return sb.String()
}

func (p *admAddrlist) getquote() string { return p.getdelimited('"', "\"\r", false) }

func (p *admAddrlist) getcomment() string { return p.getdelimited('(', ")\r", true) }

func (p *admAddrlist) getdomainliteral() string {
	return "[" + p.getdelimited('[', "]\r", false) + "]"
}

func (p *admAddrlist) getatom(atomends string) string {
	start := p.pos
	for p.more() && !admIn(p.cur(), atomends) {
		p.pos++
	}
	return string(p.field[start:p.pos])
}

func (p *admAddrlist) getphraselist() []string {
	var plist []string
	for p.more() {
		c := p.cur()
		switch {
		case admIn(c, admFWS):
			p.pos++
		case c == '"':
			plist = append(plist, p.getquote())
		case c == '(':
			p.commentlist = append(p.commentlist, p.getcomment())
		case admIn(c, admPhraseEnds):
			return plist
		default:
			plist = append(plist, p.getatom(admPhraseEnds))
		}
	}
	return plist
}

// admQuote mirrors email._parseaddr.quote.
func admQuote(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "\"", "\\\"")
}

// admEscapedChar is one item yielded by Python's _iter_escaped_chars.
type admEscapedChar struct {
	pos int
	ch  string
}

func admIterEscapedChars(addr []rune) []admEscapedChar {
	var out []admEscapedChar
	pos := 0
	escape := false
	for i, ch := range addr {
		pos = i
		if escape {
			out = append(out, admEscapedChar{i, "\\" + string(ch)})
			escape = false
		} else if ch == '\\' {
			escape = true
		} else {
			out = append(out, admEscapedChar{i, string(ch)})
		}
	}
	if escape {
		out = append(out, admEscapedChar{pos, "\\"})
	}
	return out
}

func admStripQuotedRealnames(addr []rune) []rune {
	if !strings.ContainsRune(string(addr), '"') {
		return addr
	}
	start := 0
	openPos := -1
	var result []rune
	for _, e := range admIterEscapedChars(addr) {
		if e.ch == "\"" {
			if openPos < 0 {
				openPos = e.pos
			} else {
				if start != openPos {
					result = append(result, addr[start:openPos]...)
				}
				start = e.pos + 1
				openPos = -1
			}
		}
	}
	if start < len(addr) {
		result = append(result, addr[start:]...)
	}
	return result
}

func admCheckParenthesis(addr []rune) bool {
	addr = admStripQuotedRealnames(addr)
	opens := 0
	for _, e := range admIterEscapedChars(addr) {
		if e.ch == "(" {
			opens++
		} else if e.ch == ")" {
			opens--
			if opens < 0 {
				return false
			}
		}
	}
	return opens == 0
}

// admParseAddr returns exactly what Python 3.13.5
// email.utils.parseaddr(s, strict=True) returns, or ("", "") on failure.
func admParseAddr(s string) (name, addr string) {
	field := []rune(s)
	if !admCheckParenthesis(field) {
		field = []rune("('', '')")
	}
	var addrs []admPair
	if len(field) > 0 {
		p := &admAddrlist{field: field}
		addrs = p.getaddrlist()
	}
	for i, v := range addrs {
		if strings.Contains(v.addr, "[") {
			addrs[i] = admPair{}
		}
	}
	if len(addrs) != 1 {
		return "", ""
	}
	return addrs[0].name, addrs[0].addr
}
