package instanceweb

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The remaining public / admin pages of web.py (misc area): GET /qr,
// GET /dl/{token}, GET /server-setup.sh, GET /admin/guide,
// GET+POST /admin/feedback and POST /admin/hooks/{jid}/retry. The support
// messages (im_routes.install) are in misc_im.go.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/qr"), (*App).miscQRCode},
		route{methods("GET"), pattern("/dl/{token}"), (*App).miscDownload},
		route{methods("POST"), pattern("/admin/hooks/{jid}/retry"), (*App).miscHookRetry},
		route{methods("GET"), exact("/admin/guide"), (*App).miscAdminGuide},
		route{methods("GET"), exact("/admin/feedback"), (*App).miscFeedbackPage},
		route{methods("POST"), exact("/admin/feedback"), (*App).miscFeedbackSubmit},
		route{methods("GET"), exact("/server-setup.sh"), (*App).miscSetupScript},
	)
}

// GET /qr
func (a *App) miscQRCode(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	text, _ := miscQuery(r, "text")
	enc := a.miscQR()
	if enc == nil {
		resp := newResponse(501)
		resp.header.Set("Content-Type", "image/png")
		return resp, nil
	}
	text = miscRunes(text, 2000)
	if text == "" {
		text = " "
	}
	png, err := enc(text)
	if err != nil {
		return nil, err
	}
	resp := newResponse(200)
	resp.header.Set("Content-Type", "image/png")
	resp.body = png
	return resp, nil
}

// ---------- GET /dl/{token} ----------

// GET /dl/{token}
func (a *App) miscDownload(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	if !a.Settings.EnableDistribute {
		return textResponse(404, "Not found"), nil
	}
	c := r.Context()
	row, err := a.Store.Row(c, "SELECT * FROM distributions WHERE download_token=? AND delivery_mode='package'", p["token"])
	if err != nil {
		return nil, err
	}
	if row == nil || pyStr(row["status"]) != "active" || miscLE(row["expires_at"], a.nowUnix()) {
		return textResponse(404, "链接已失效 (link expired)"), nil
	}
	pkg := pyStr(row["package_path"])
	if pkg == "" {
		pkg = "." // Path("")
	}
	fi, err := os.Stat(pkg)
	if err != nil || !fi.Mode().IsRegular() {
		return textResponse(404, "文件不存在 (file not found)"), nil
	}
	if _, err := a.Store.DB.ExecContext(c, "INSERT INTO distribution_events (distribution_id, action, detail, actor, created_at)"+
		" VALUES (?,?,?,?,?)", row["id"], "downloaded", "", "", a.nowUnix()); err != nil {
		return nil, err
	}
	return a.miscFileResponse(w, r, pkg, pyStr(row["order_id"])+".zip", "application/zip")
}

func miscLE(v any, now int64) bool {
	if n, ok := v.(int64); ok {
		return n <= now
	}
	f, ok := toFloatIf(v)
	return !ok || f <= float64(now)
}

// miscFileResponse mirrors starlette.responses.FileResponse(path,
// filename=..., media_type=...) for GET: stat headers, Range / If-Range
// handling (206, multipart/byteranges, 400, 416), streamed body.
func (a *App) miscFileResponse(w http.ResponseWriter, r *http.Request, path, filename, mediaType string) (*response, error) {
	resp := newResponse(200)
	resp.header.Set("Content-Type", mediaType)
	resp.header.Set("Accept-Ranges", "bytes")
	if q := miscPyQuote(filename); q != filename {
		resp.header.Set("Content-Disposition", "attachment; filename*=utf-8''"+q)
	} else {
		resp.header.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("File at path %s does not exist.", path)
	}
	size := fi.Size()
	mt := fi.ModTime()
	mtime := float64(mt.Unix()) + float64(mt.Nanosecond())*1e-9
	lastMod := time.Unix(mt.Unix(), 0).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	sum := md5.Sum([]byte(pyFloatRepr(mtime) + "-" + strconv.FormatInt(size, 10)))
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	resp.header.Set("Last-Modified", lastMod)
	resp.header.Set("Etag", etag)

	type span struct{ start, end int64 }
	var ranges []span
	_, hasRange := r.Header["Range"]
	_, hasIfRange := r.Header["If-Range"]
	useRange := hasRange
	if hasIfRange {
		v := r.Header.Get("If-Range")
		if strings.HasPrefix(v, "W/") || (v != lastMod && v != etag) {
			useRange = false
		}
	}
	if useRange {
		hr := r.Header.Get("Range")
		units, rest, ok := strings.Cut(hr, "=")
		if !ok {
			return textResponse(400, "Malformed range header."), nil
		}
		if strings.ToLower(admStrip(units)) != "bytes" {
			return textResponse(400, "Only support bytes range"), nil
		}
		if strings.Count(rest, ",")+1 <= 100 {
			for _, part := range strings.Split(rest, ",") {
				part = admStrip(part)
				if part == "" || part == "-" || !strings.Contains(part, "-") {
					continue
				}
				ss, es, _ := strings.Cut(part, "-")
				ss, es = admStrip(ss), admStrip(es)
				var st, en int64
				if ss != "" {
					n, ok := pyInt(ss)
					if !ok {
						continue
					}
					st = n
				} else {
					n, ok := pyInt(es)
					if !ok {
						continue
					}
					st = size - n
					if st < 0 {
						st = 0
					}
				}
				en = size
				if ss != "" && es != "" {
					n, ok := pyInt(es)
					if !ok {
						continue
					}
					if n < size {
						en = n + 1
					}
				}
				ranges = append(ranges, span{st, en})
			}
			if len(ranges) == 0 {
				return textResponse(400, "Range header: range must be requested"), nil
			}
			for _, sp := range ranges {
				if !(0 <= sp.start && sp.start < size) {
					bad := textResponse(416, "")
					bad.header.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
					return bad, nil
				}
			}
			for _, sp := range ranges {
				if sp.start >= sp.end {
					return textResponse(400, "Range header: start must be less than end"), nil
				}
			}
			if len(ranges) > 1 {
				sort.Slice(ranges, func(i, j int) bool {
					if ranges[i].start != ranges[j].start {
						return ranges[i].start < ranges[j].start
					}
					return ranges[i].end < ranges[j].end
				})
				merged := []span{ranges[0]}
				for _, sp := range ranges[1:] {
					last := &merged[len(merged)-1]
					if sp.start <= last.end {
						if sp.end > last.end {
							last.end = sp.end
						}
					} else {
						merged = append(merged, sp)
					}
				}
				ranges = merged
			}
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var parts [][3]any // header bytes, start, end
	length := size
	switch len(ranges) {
	case 0:
	case 1:
		resp.status = 206
		resp.header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", ranges[0].start, ranges[0].end-1, size))
		length = ranges[0].end - ranges[0].start
	default:
		resp.status = 206
		b := make([]byte, 13)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		boundary := hex.EncodeToString(b)
		ct := resp.header.Get("Content-Type")
		resp.header.Set("Content-Type", "multipart/byteranges; boundary="+boundary)
		length = 0
		for _, sp := range ranges {
			h := fmt.Sprintf("--%s\r\nContent-Type: %s\r\nContent-Range: bytes %d-%d/%d\r\n\r\n", boundary, ct, sp.start, sp.end-1, size)
			parts = append(parts, [3]any{h, sp.start, sp.end})
			length += int64(len(h)) + sp.end - sp.start + 2
		}
		length += int64(4 + len(boundary))
		parts = append(parts, [3]any{"--" + boundary + "--", int64(0), int64(0)})
	}
	a.securityHeaders(r, resp)
	h := w.Header()
	for k, vs := range resp.header {
		h[k] = vs
	}
	for _, ck := range resp.cookies {
		h.Add("Set-Cookie", ck)
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(resp.status)
	switch {
	case len(ranges) == 1:
		f.Seek(ranges[0].start, io.SeekStart)
		io.CopyN(w, f, length)
	case len(ranges) > 1:
		for i, pt := range parts {
			io.WriteString(w, pt[0].(string))
			if i == len(parts)-1 {
				break
			}
			st, en := pt[1].(int64), pt[2].(int64)
			f.Seek(st, io.SeekStart)
			io.CopyN(w, f, en-st)
			io.WriteString(w, "\r\n")
		}
	default:
		io.Copy(w, f)
	}
	return nil, nil
}

// miscPyQuote mirrors urllib.parse.quote(s) (safe "/", UTF-8).
func miscPyQuote(s string) string {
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

// ---------- GET /server-setup.sh ----------

// GET /server-setup.sh: the versioned release script only
// (SETUP_SCRIPT_CANDIDATES), read as text (universal newlines).
func (a *App) miscSetupScript(_ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
	path := a.miscSetupScriptPath()
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			if !utf8.Valid(raw) {
				return nil, errors.New("UnicodeDecodeError reading " + path)
			}
			raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
			raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
			resp := newResponse(200)
			resp.header.Set("Content-Type", "text/x-shellscript; charset=utf-8")
			resp.body = raw
			return resp, nil
		}
	}
	return textResponse(404, "not found"), nil
}

// ---------- admin pages ----------

// POST /admin/hooks/{jid}/retry
func (a *App) miscHookRetry(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	jid, bad := admPathInt(p["jid"], "jid")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	c := r.Context()
	// hooks.retry: back to pending with a fresh count, then deliver_due.
	err := a.usrTx(c, func(conn *sql.Conn) error {
		now := a.nowUnix()
		if _, err := conn.ExecContext(c, "UPDATE hook_jobs SET status='pending', attempts=0, next_at=?, updated_at=? "+
			"WHERE id=? AND status='failed'", now, now, jid); err != nil {
			return err
		}
		return a.audit(c, conn, actorOf(s), "hook.retry_manual", strconv.FormatInt(jid, 10), "")
	})
	if err != nil {
		return nil, err
	}
	if _, err := a.HooksDeliverDue(c); err != nil {
		return nil, err
	}
	return a.redirect("/admin/status", s, a.tr(r, "已重新执行，结果见下方。"), ""), nil
}

// GET /admin/guide
func (a *App) miscAdminGuide(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	g := a.guideContext("示例用户", "sk-示例", "claude-opus-4-5", true)
	return a.render(r, "admin_guide", s, map[string]any{"g": g})
}

var miscFeedbackCategories = []string{"故障", "功能建议", "使用咨询", "其他"}

func miscSupportEmail(a *App) string {
	v := ""
	if a.Settings.Env != nil {
		v = admStrip(a.Settings.Env("PLATFORM_SUPPORT_EMAIL"))
	}
	if v == "" {
		return "hello@openwises.com"
	}
	return v
}

// GET /admin/feedback
func (a *App) miscFeedbackPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	rows, err := a.Store.Rows(c, "SELECT * FROM feedback ORDER BY id DESC LIMIT 200")
	if err != nil {
		return nil, err
	}
	contact, _, err := a.Store.KVGet(c, "feedback_contact")
	if err != nil {
		return nil, err
	}
	cats := make([]any, len(miscFeedbackCategories))
	for i, v := range miscFeedbackCategories {
		cats[i] = v
	}
	return a.render(r, "admin_feedback", s, map[string]any{"rows": asList(rows), "cats": cats,
		"contact_prefill": contact, "page_prefill": r.Header.Get("Referer"),
		"smtp_ok": a.mailConfigured(c), "support_email": miscSupportEmail(a),
		"FB_STATUS": map[string]any{"new": "待处理", "done": "已处理"}})
}

// POST /admin/feedback
func (a *App) miscFeedbackSubmit(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	get := func(k string) string { v, _ := formGet(form, k); return v }
	title := admStrip(get("title"))
	content := admStrip(get("content"))
	category := "故障"
	if v := get("category"); v != "" {
		category = admStrip(v)
	}
	known := false
	for _, k := range miscFeedbackCategories {
		known = known || k == category
	}
	if !known {
		category = "故障"
	}
	contact := admStrip(get("contact"))
	pageURL := admStrip(get("page_url"))
	if title == "" || content == "" {
		return a.redirect("/admin/feedback", s, "", a.tr(r, "标题和问题描述必填")), nil
	}
	c := r.Context()
	ts := a.nowUnix()
	err = a.usrTx(c, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(c, "INSERT INTO feedback (created_at, title, category, content, contact, page_url, status)"+
			" VALUES (?,?,?,?,?,?,'new')", ts, title, category, content, contact, pageURL)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		return a.audit(c, conn, actorOf(s), "feedback.create", fmt.Sprintf("#%d", id), category+": "+miscRunes(title, 60))
	})
	if err != nil {
		return nil, err
	}
	if contact != "" {
		if err := a.Store.KVSet(c, "feedback_contact", contact, a.nowUnix()); err != nil {
			return nil, err
		}
	}
	var note string
	if a.mailConfigured(c) {
		orNone := func(v, none string) string {
			if v == "" {
				return none
			}
			return v
		}
		body := "标题：" + title + "\n分类：" + category + "\n\n问题描述：\n" + content + "\n\n" +
			"联系方式：" + orNone(contact, "（未留）") + "\n出问题的页面：" + orNone(pageURL, "（未填）") + "\n" +
			"提交时间：" + a.Pages.fmtTS(ts, true) + "\n" +
			"实例地址：" + a.Settings.BaseURL + "\n网关地址：" + a.Settings.GatewayPublicURL + "\n"
		sent := false
		if a.Mail != nil {
			sent, _ = a.Mail.Send(c, miscSupportEmail(a), "[平台反馈]["+category+"] "+title, body, "")
		}
		if sent {
			note = a.tr(r, "已发送邮件通知到平台方支持邮箱。")
		} else {
			note = a.tr(r, "已保存，但邮件通知发送失败，请检查邮件设置。")
		}
	} else {
		note = a.tr(r, "已保存在本页记录中（未配置邮件，未发送通知）。")
	}
	return a.redirect("/admin/feedback", s, a.trf(r, "反馈提交成功。{note}", "note", note), ""), nil
}
