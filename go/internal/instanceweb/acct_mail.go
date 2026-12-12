package instanceweb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// ---------- email.utils.parseaddr (Python 3.13, strict=True) ----------

const (
	acctAddrSpecials = "()<>@,:;.\"[]"
	acctAddrLWS      = " \t"
	acctAddrCR       = "\r\n"
)

type acctAddrParser struct {
	field       []rune
	pos         int
	commentlist []string
}

type acctAddrPair struct{ name, addr string }

func acctIn(r rune, set string) bool { return strings.ContainsRune(set, r) }

var (
	acctAtomEnds   = acctAddrSpecials + acctAddrLWS + acctAddrCR
	acctPhraseEnds = strings.Replace(acctAtomEnds, ".", "", 1)
)

func (p *acctAddrParser) more() bool { return p.pos < len(p.field) }
func (p *acctAddrParser) cur() rune  { return p.field[p.pos] }

func (p *acctAddrParser) gotonext() string {
	var ws []rune
	for p.more() {
		c := p.cur()
		if acctIn(c, acctAddrLWS+"\n\r") {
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

func (p *acctAddrParser) getaddrlist() []acctAddrPair {
	var result []acctAddrPair
	for p.more() {
		ad := p.getaddress()
		if len(ad) > 0 {
			result = append(result, ad...)
		} else {
			result = append(result, acctAddrPair{})
		}
	}
	return result
}

func (p *acctAddrParser) getaddress() []acctAddrPair {
	p.commentlist = nil
	p.gotonext()
	// Python restores the same (already appended-to) comment list object,
	// so comments read by getphraselist are kept.
	oldpos := p.pos
	plist := p.getphraselist()
	p.gotonext()
	var out []acctAddrPair
	switch {
	case p.pos >= len(p.field):
		if len(plist) > 0 {
			out = []acctAddrPair{{strings.Join(p.commentlist, " "), plist[0]}}
		}
	case acctIn(p.cur(), ".@"):
		p.pos = oldpos
		spec := p.getaddrspec()
		out = []acctAddrPair{{strings.Join(p.commentlist, " "), spec}}
	case p.cur() == ':':
		n := len(p.field)
		p.pos++
		for p.more() {
			p.gotonext()
			if p.pos < n && p.cur() == ';' {
				p.pos++
				break
			}
			out = append(out, p.getaddress()...)
		}
	case p.cur() == '<':
		route := p.getrouteaddr()
		if len(p.commentlist) > 0 {
			out = []acctAddrPair{{strings.Join(plist, " ") + " (" + strings.Join(p.commentlist, " ") + ")", route}}
		} else {
			out = []acctAddrPair{{strings.Join(plist, " "), route}}
		}
	default:
		if len(plist) > 0 {
			out = []acctAddrPair{{strings.Join(p.commentlist, " "), plist[0]}}
		} else if acctIn(p.cur(), acctAddrSpecials) {
			p.pos++
		}
	}
	p.gotonext()
	if p.more() && p.cur() == ',' {
		p.pos++
	}
	return out
}

func (p *acctAddrParser) getrouteaddr() string {
	if p.cur() != '<' {
		return ""
	}
	expectroute := false
	p.pos++
	p.gotonext()
	adlist := ""
	for p.more() {
		switch {
		case expectroute:
			p.getdomain()
			expectroute = false
		case p.cur() == '>':
			p.pos++
			return adlist
		case p.cur() == '@':
			p.pos++
			expectroute = true
		case p.cur() == ':':
			p.pos++
		default:
			adlist = p.getaddrspec()
			p.pos++
			return adlist
		}
		p.gotonext()
	}
	return adlist
}

func (p *acctAddrParser) getaddrspec() string {
	var aslist []string
	p.gotonext()
	blank := func() bool { return len(aslist) > 0 && strings.TrimSpace(aslist[len(aslist)-1]) == "" }
	for p.more() {
		preserve := true
		c := p.cur()
		if c == '.' {
			if blank() {
				aslist = aslist[:len(aslist)-1]
			}
			aslist = append(aslist, ".")
			p.pos++
			preserve = false
		} else if c == '"' {
			q := strings.ReplaceAll(strings.ReplaceAll(p.getquote(), `\`, `\\`), `"`, `\"`)
			aslist = append(aslist, `"`+q+`"`)
		} else if acctIn(c, acctAtomEnds) {
			if blank() {
				aslist = aslist[:len(aslist)-1]
			}
			break
		} else {
			aslist = append(aslist, p.getatom(acctAtomEnds))
		}
		ws := p.gotonext()
		if preserve && ws != "" {
			aslist = append(aslist, ws)
		}
	}
	if p.pos >= len(p.field) || p.cur() != '@' {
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

func (p *acctAddrParser) getdomain() string {
	var sd []string
	for p.more() {
		c := p.cur()
		switch {
		case acctIn(c, acctAddrLWS):
			p.pos++
		case c == '(':
			p.commentlist = append(p.commentlist, p.getcomment())
		case c == '[':
			sd = append(sd, "["+p.getdelimited('[', "]\r", false)+"]")
		case c == '.':
			p.pos++
			sd = append(sd, ".")
		case c == '@':
			return ""
		case acctIn(c, acctAtomEnds):
			return strings.Join(sd, "")
		default:
			sd = append(sd, p.getatom(acctAtomEnds))
		}
	}
	return strings.Join(sd, "")
}

func (p *acctAddrParser) getdelimited(begin rune, ends string, comments bool) string {
	if p.cur() != begin {
		return ""
	}
	var s []string
	quote := false
	p.pos++
	for p.more() {
		c := p.cur()
		if quote {
			s = append(s, string(c))
			quote = false
		} else if acctIn(c, ends) {
			p.pos++
			break
		} else if comments && c == '(' {
			s = append(s, p.getcomment())
			continue
		} else if c == '\\' {
			quote = true
		} else {
			s = append(s, string(c))
		}
		p.pos++
	}
	return strings.Join(s, "")
}

func (p *acctAddrParser) getquote() string   { return p.getdelimited('"', "\"\r", false) }
func (p *acctAddrParser) getcomment() string { return p.getdelimited('(', ")\r", true) }

func (p *acctAddrParser) getatom(ends string) string {
	var b strings.Builder
	for p.more() {
		if acctIn(p.cur(), ends) {
			break
		}
		b.WriteRune(p.cur())
		p.pos++
	}
	return b.String()
}

func (p *acctAddrParser) getphraselist() []string {
	var plist []string
	for p.more() {
		c := p.cur()
		switch {
		case acctIn(c, acctAddrLWS+acctAddrCR):
			p.pos++
		case c == '"':
			plist = append(plist, p.getquote())
		case c == '(':
			p.commentlist = append(p.commentlist, p.getcomment())
		case acctIn(c, acctPhraseEnds):
			return plist
		default:
			plist = append(plist, p.getatom(acctPhraseEnds))
		}
	}
	return plist
}

// acctEscapedChars mirrors email.utils._iter_escaped_chars.
func acctEscapedChars(addr []rune, fn func(pos int, ch string)) {
	escape := false
	pos := 0
	for i, c := range addr {
		pos = i
		if escape {
			fn(i, `\`+string(c))
			escape = false
		} else if c == '\\' {
			escape = true
		} else {
			fn(i, string(c))
		}
	}
	if escape {
		fn(pos, `\`)
	}
}

func acctStripQuotedRealnames(addr []rune) []rune {
	if !strings.ContainsRune(string(addr), '"') {
		return addr
	}
	start, open := 0, -1
	var out []rune
	acctEscapedChars(addr, func(pos int, ch string) {
		if ch == `"` {
			if open < 0 {
				open = pos
			} else {
				if start != open {
					out = append(out, addr[start:open]...)
				}
				start = pos + 1
				open = -1
			}
		}
	})
	if start < len(addr) {
		out = append(out, addr[start:]...)
	}
	return out
}

func acctCheckParenthesis(addr string) bool {
	opens := 0
	ok := true
	acctEscapedChars(acctStripQuotedRealnames([]rune(addr)), func(_ int, ch string) {
		switch ch {
		case "(":
			opens++
		case ")":
			opens--
			if opens < 0 {
				ok = false
			}
		}
	})
	return ok && opens == 0
}

// acctParseAddr mirrors email.utils.parseaddr(addr) with strict=True.
func acctParseAddr(addr string) (string, string) {
	if !acctCheckParenthesis(addr) {
		addr = "('', '')"
	}
	var list []acctAddrPair
	if addr != "" {
		p := &acctAddrParser{field: []rune(addr)}
		list = p.getaddrlist()
	}
	for i, v := range list {
		if strings.Contains(v.addr, "[") {
			list[i] = acctAddrPair{}
		}
	}
	if len(list) != 1 {
		return "", ""
	}
	return list[0].name, list[0].addr
}

// acctValidAddress mirrors mailer._valid_address.
func acctValidAddress(v string) bool {
	if v == "" || strings.ContainsAny(v, "\r\n") {
		return false
	}
	_, address := acctParseAddr(v)
	at := strings.LastIndex(address, "@")
	return address != "" && strings.Count(address, "@") == 1 && address[at+1:] != ""
}

// ---------- mailer.send ----------

// AcctSMTPConfig is mailer._smtp_cfg().
type AcctSMTPConfig struct {
	Host     string
	Port     int
	User     string
	Pass     string
	From     string
	StartTLS bool
}

// AcctMail is one message as mailer.send builds it.
type AcctMail struct {
	FromName, FromAddr string
	To, Subject        string
	Text, HTML         string
}

const acctMailTimeout = 20 * time.Second

// AcctMailer ports mailer.send: SMTP (implicit TLS or STARTTLS) or the
// Resend / mail-relay HTTPS API, with mailer.py's validation and error
// texts. SMTP and Transport are test seams; nil uses the network.
type AcctMailer struct {
	App *App
	// SMTP delivers one message (nil: acctSMTPDeliver over the network).
	SMTP func(ctx context.Context, cfg AcctSMTPConfig, m AcctMail) error
	// Transport carries API sends (nil: a proxy-less default transport).
	Transport http.RoundTripper
}

func (m *AcctMailer) smtpConfig(ctx context.Context) AcctSMTPConfig {
	a := m.App
	port := 587
	if n, ok := pyInt(acctPyStrip(a.mailPick(ctx, "smtp_port", "PLATFORM_SMTP_PORT", "587"))); ok {
		port = int(n)
	}
	tlsFlag := strings.ToLower(a.mailPick(ctx, "smtp_tls", "PLATFORM_SMTP_STARTTLS", "1"))
	return AcctSMTPConfig{Host: a.mailPick(ctx, "smtp_host", "PLATFORM_SMTP_HOST", ""), Port: port,
		User: a.mailPick(ctx, "smtp_user", "PLATFORM_SMTP_USER", ""), Pass: a.mailPick(ctx, "smtp_pass", "PLATFORM_SMTP_PASS", ""),
		From: a.mailPick(ctx, "smtp_from", "PLATFORM_SMTP_FROM", ""), StartTLS: tlsFlag == "1" || tlsFlag == "true" || tlsFlag == "yes"}
}

// Send mirrors mailer.send(to, subject, text, html=None) -> (ok, error).
func (m *AcctMailer) Send(ctx context.Context, to, subject, text, html string) (bool, string) {
	a := m.App
	if to == "" || !a.mailConfigured(ctx) {
		return false, ""
	}
	if !acctValidAddress(to) || strings.ContainsAny(subject, "\r\n") {
		return false, "邮件地址或标题格式无效"
	}
	kind := a.mailPick(ctx, "mail_provider", "PLATFORM_MAIL_PROVIDER", "smtp")
	if kind != "smtp" {
		return m.sendAPI(ctx, kind, to, subject, text, html)
	}
	cfg := m.smtpConfig(ctx)
	name, addr := acctParseAddr(cfg.From)
	msg := AcctMail{FromName: name, FromAddr: addr, To: to, Subject: subject, Text: text, HTML: html}
	deliver := m.SMTP
	if deliver == nil {
		deliver = acctSMTPDeliver
	}
	if err := deliver(ctx, cfg, msg); err != nil {
		return false, "SMTP 发送失败，请检查账号凭据和 TLS 配置"
	}
	return true, ""
}

func (m *AcctMailer) sendAPI(ctx context.Context, kind, to, subject, text, html string) (bool, string) {
	a := m.App
	prefix := "resend"
	if kind != "resend" {
		prefix = mailProviderPrefix
	}
	env := "PLATFORM_" + strings.ToUpper(prefix)
	endpoint := "https://api.resend.com/emails"
	if kind != "resend" {
		endpoint = a.mailPick(ctx, prefix+"_url", env+"_URL", "")
	}
	key := a.mailPick(ctx, prefix+"_api_key", env+"_API_KEY", "")
	from := a.mailPick(ctx, prefix+"_from", env+"_FROM", "")
	payload := NewOMap()
	payload.Set("from", from)
	payload.Set("to", []any{to})
	payload.Set("subject", subject)
	payload.Set("text", text)
	if html != "" {
		payload.Set("html", html)
	}
	body, err := pyJSON(payload, true)
	if err != nil {
		return false, "暂时无法连接邮件服务商，尚未确认发送"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, "暂时无法连接邮件服务商，尚未确认发送"
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", mailUserAgent)
	rt := m.Transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		rt = t
	}
	// Do not forward credentials through redirects or retry an ambiguous send.
	client := &http.Client{Transport: rt, Timeout: acctMailTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false, "暂时无法连接邮件服务商，尚未确认发送"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, "邮件服务商拒绝请求，请检查凭据和发送权限"
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		return false, "暂时无法连接邮件服务商，尚未确认发送"
	}
	data, err := parsePyJSON(raw)
	if err != nil {
		return false, "暂时无法连接邮件服务商，尚未确认发送"
	}
	obj, ok := data.(*OMap)
	if !ok || !truthy(obj.Value("id")) {
		return false, "邮件服务商未返回发送记录编号"
	}
	return true, ""
}

// acctSMTPDeliver sends one message like smtplib: SMTP_SSL when STARTTLS
// is off, otherwise SMTP + STARTTLS; LOGIN only when a user is set.
func acctSMTPDeliver(ctx context.Context, cfg AcctSMTPConfig, m AcctMail) error {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := &net.Dialer{Timeout: acctMailTimeout}
	tlsCfg := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if cfg.StartTLS {
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(3 * acctMailTimeout))
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if cfg.StartTLS {
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if cfg.User != "" {
		ok, mechs := c.Extension("AUTH")
		if !ok {
			return errors.New("smtp: AUTH not supported")
		}
		var auth smtp.Auth = smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)
		if !strings.Contains(" "+strings.ToUpper(mechs)+" ", " PLAIN ") && strings.Contains(" "+strings.ToUpper(mechs)+" ", " LOGIN ") {
			auth = acctLoginAuth{cfg.User, cfg.Pass}
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	raw, err := acctBuildMessage(m)
	if err != nil {
		return err
	}
	if err := c.Mail(m.FromAddr); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

type acctLoginAuth struct{ user, pass string }

func (l acctLoginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }
func (l acctLoginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(from))) {
	case "username:":
		return []byte(l.user), nil
	case "password:":
		return []byte(l.pass), nil
	}
	return nil, fmt.Errorf("smtp: unexpected LOGIN challenge")
}

func acctHeaderText(s string) string {
	for _, r := range s {
		if r > 126 || r < 32 {
			return mime.BEncoding.Encode("utf-8", s)
		}
	}
	return s
}

// acctBuildMessage renders the RFC 5322 message (UTF-8 text, optional
// HTML alternative). It is not byte-identical to Python's EmailMessage.
func acctBuildMessage(m AcctMail) ([]byte, error) {
	var b bytes.Buffer
	from := m.FromAddr
	if m.FromName != "" {
		from = (&mail.Address{Name: m.FromName, Address: m.FromAddr}).String()
	}
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n", from, m.To, acctHeaderText(m.Subject))
	part := func(w io.Writer, s string) {
		enc := base64.StdEncoding.EncodeToString([]byte(s))
		for len(enc) > 76 {
			io.WriteString(w, enc[:76]+"\r\n")
			enc = enc[76:]
		}
		io.WriteString(w, enc+"\r\n")
	}
	if m.HTML == "" {
		b.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		part(&b, m.Text)
		return b.Bytes(), nil
	}
	mw := multipart.NewWriter(&b)
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", mw.Boundary())
	for _, p := range [][2]string{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", p[0]+"; charset=\"utf-8\"")
		h.Set("Content-Transfer-Encoding", "base64")
		w, err := mw.CreatePart(h)
		if err != nil {
			return nil, err
		}
		part(w, p[1])
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// acctSendMail calls a.Mail (mailer.send); a missing mailer is "not sent".
func (a *App) acctSendMail(ctx context.Context, to, subject, text string) bool {
	if a.Mail == nil {
		return false
	}
	ok, _ := a.Mail.Send(ctx, to, subject, text, "")
	return ok
}
