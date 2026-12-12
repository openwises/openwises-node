package instanceweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"
)

// Portal 「文件」 page: list, upload and download files in the signed-in
// buyer's own ~/workspace while the IDE is not open.
//
//	GET  /portal/files?p=dir           folder listing + upload form
//	GET  /portal/files/download?p=x    a file, or a folder as .zip
//	POST /portal/files/upload?p=dir    multipart files (csrf in the form query)
//
// The web process never opens buyer files itself: every call goes to the
// pinned root job cmd/ide-workspace-files-job, which drops to the buyer's
// own uid and resolves paths beneath ~/workspace only. The account name it
// gets is always "u_" + the session user's own username.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/portal/files"), (*App).portalFilesPage},
		route{methods("GET"), exact("/portal/files/download"), (*App).portalFilesDownload},
		route{methods("POST"), exact("/portal/files/upload"), (*App).portalFilesUpload},
	)
}

// WorkspaceFilesRunner runs the job with args; stdin may be nil. A job
// refusal comes back as *WorkspaceFilesError.
type WorkspaceFilesRunner interface {
	Run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error
}

// WorkspaceFilesError is the job's {"error": code}.
type WorkspaceFilesError struct{ Code string }

func (e *WorkspaceFilesError) Error() string { return "workspace files: " + e.Code }

// SudoWorkspaceFiles runs the pinned job binary through sudo -n.
type SudoWorkspaceFiles struct{ Path, SHA256 string }

// NewSudoWorkspaceFiles checks that path is absolute and matches sha.
func NewSudoWorkspaceFiles(p, sha string) (*SudoWorkspaceFiles, error) {
	if !path.IsAbs(p) || len(sha) != 64 {
		return nil, errors.New("-ide-files-job: absolute path and -ide-files-job-sha256 required")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(sha) {
		return nil, fmt.Errorf("-ide-files-job %s: sha256 mismatch", p)
	}
	return &SudoWorkspaceFiles{Path: p, SHA256: sha}, nil
}

func (s *SudoWorkspaceFiles) Run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", append([]string{"-n", s.Path}, args...)...)
	cmd.Stdin, cmd.Stdout = stdin, stdout
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{b: &stderr, n: 4096}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	err := cmd.Run()
	if err == nil {
		return nil
	}
	var e struct{ Error string }
	if json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &e) == nil && e.Error != "" {
		return &WorkspaceFilesError{Code: e.Error}
	}
	return fmt.Errorf("workspace files job: %v: %s", err, strings.TrimSpace(stderr.String()))
}

type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// filesUser returns the session buyer and its IDE account name when the
// page is available to them (signed in, active, plan not expired, IDE
// provisioned). A nil user means "send to login".
func (a *App) filesUser(r *http.Request) (map[string]any, *OMap, string, error) {
	u, s, err := a.portalUser(r)
	if err != nil || u == nil {
		return nil, s, "", err
	}
	if a.WorkspaceFiles == nil {
		return u, s, "", nil
	}
	exp, _ := toInt64(u["expires_at"])
	if pyStr(u["status"]) != "active" || exp <= a.nowUnix() {
		return u, s, "", nil
	}
	name := pyStr(u["username"])
	if !ideUsername.MatchString(name) {
		return u, s, "", nil
	}
	row, err := a.Store.Row(r.Context(), "SELECT user_id FROM ide_access WHERE user_id=?", u["id"])
	if err != nil || row == nil {
		return u, s, "", err
	}
	return u, s, "u_" + name, nil
}

func (a *App) filesMsg(r *http.Request, err error) string {
	var je *WorkspaceFilesError
	code := ""
	if errors.As(err, &je) {
		code = je.Code
	}
	switch code {
	case "bad_path":
		return filesT(r, a, "这个文件名或路径不能使用。", "This file name or path cannot be used.")
	case "not_found":
		return filesT(r, a, "找不到这个文件或文件夹，可能已被移动或删除。", "File or folder not found. It may have been moved or deleted.")
	case "too_large":
		return filesT(r, a, "文件太大：网页上传每个文件最大 100 MB。更大的文件请打开工作台，拖进左侧文件列表。", "File too large: web upload takes up to 100 MB per file. For larger files, open the workspace and drag them into the file list.")
	}
	a.logf("instanceweb: workspace files: %v", err)
	return filesT(r, a, "工作区暂时打不开，请稍后再试。", "The workspace cannot be opened right now. Try again later.")
}

func filesDir(p string) string {
	p = strings.Trim(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func filesURL(dir string) string {
	if dir == "" {
		return "/portal/files"
	}
	return "/portal/files?p=" + url.QueryEscape(dir)
}

// GET /portal/files
func (a *App) portalFilesPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, osUser, err := a.filesUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if osUser != "" && pyStr(u["status"]) == "active" {
		// the files page also opens the IDE (owner 2026-11-14)
		id, _ := toInt64(u["id"])
		a.ensureStartupExtension(id, pyStr(u["username"]), false)
	}
	ctx := map[string]any{"u": u, "files_on": osUser != "", "dir": "", "crumbs": []any{}, "entries": []any{},
		"parent": "", "max_mb": 100}
	if osUser != "" {
		dir := filesDir(r.URL.Query().Get("p"))
		var out bytes.Buffer
		c, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		err := a.WorkspaceFiles.Run(c, []string{"--os-user", osUser, "--op", "list", "--path", dir}, nil, &out)
		cancel()
		var res struct {
			Entries []struct {
				Name  string `json:"name"`
				Dir   bool   `json:"dir"`
				Size  int64  `json:"size"`
				MTime int64  `json:"mtime"`
			} `json:"entries"`
		}
		if err == nil {
			err = json.Unmarshal(out.Bytes(), &res)
		}
		if err != nil {
			if dir != "" {
				return a.redirect("/portal/files", s, "", a.filesMsg(r, err)), nil
			}
			ctx["list_error"] = a.filesMsg(r, err)
		}
		entries := []any{}
		for _, e := range res.Entries {
			p := e.Name
			if dir != "" {
				p = dir + "/" + e.Name
			}
			entries = append(entries, map[string]any{"name": e.Name, "dir": e.Dir, "size": humanSize(e.Size),
				"mtime": e.MTime, "open": filesURL(p), "download": "/portal/files/download?p=" + url.QueryEscape(p)})
		}
		crumbs := []any{}
		if dir != "" {
			acc := ""
			for _, part := range strings.Split(dir, "/") {
				acc = strings.TrimPrefix(acc+"/"+part, "/")
				crumbs = append(crumbs, map[string]any{"name": part, "url": filesURL(acc)})
			}
			parent := path.Dir(dir)
			if parent == "." {
				parent = ""
			}
			ctx["parent"] = filesURL(parent)
		}
		ctx["dir"], ctx["entries"], ctx["crumbs"] = dir, entries, crumbs
		ctx["upload_action"] = "/portal/files/upload?p=" + url.QueryEscape(dir)
		ctx["zip_all"] = "/portal/files/download?p=" + url.QueryEscape(dir)
	}
	resp, err := a.render(r, "portal_files", s, ctx)
	if err != nil {
		return nil, err
	}
	resp.header.Set("Cache-Control", "no-store, private")
	a.setSession(resp, s)
	return resp, nil
}

func humanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	case n < 1<<30:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
}

// headerWriter holds the job's first JSON line, then streams the body to w.
type headerWriter struct {
	w      http.ResponseWriter
	head   bytes.Buffer
	ready  bool
	failed bool
}

func (h *headerWriter) Write(p []byte) (int, error) {
	if h.ready {
		return h.w.Write(p)
	}
	n := len(p)
	i := bytes.IndexByte(p, '\n')
	if i < 0 {
		if h.head.Len()+len(p) > 4096 {
			h.failed = true
			return 0, errors.New("bad job header")
		}
		h.head.Write(p)
		return n, nil
	}
	h.head.Write(p[:i])
	var meta struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	if json.Unmarshal(h.head.Bytes(), &meta) != nil || (meta.Kind != "file" && meta.Kind != "zip") {
		h.failed = true
		return 0, errors.New("bad job header")
	}
	hd := h.w.Header()
	ctype := "application/zip"
	if meta.Kind == "file" {
		ctype = "application/octet-stream"
		hd.Set("Content-Length", fmt.Sprint(meta.Size))
	}
	hd.Set("Content-Type", ctype)
	hd.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": meta.Name}))
	hd.Set("Cache-Control", "no-store, private")
	hd.Set("X-Content-Type-Options", "nosniff")
	h.w.WriteHeader(200)
	h.ready = true
	if _, err := h.w.Write(p[i+1:]); err != nil {
		return 0, err
	}
	return n, nil
}

// GET /portal/files/download
func (a *App) portalFilesDownload(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, osUser, err := a.filesUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if osUser == "" {
		return a.redirect("/portal", s, "", filesT(r, a, "文件功能暂不可用。", "Files are not available for your account.")), nil
	}
	p := filesDir(r.URL.Query().Get("p"))
	hw := &headerWriter{w: w}
	c, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	defer cancel()
	err = a.WorkspaceFiles.Run(c, []string{"--os-user", osUser, "--op", "get", "--path", p}, nil, hw)
	if hw.ready {
		if err != nil {
			a.logf("instanceweb: workspace download stopped: %v", err)
		}
		return nil, nil
	}
	if err == nil {
		err = errors.New("empty job output")
	}
	back := path.Dir(p)
	if back == "." {
		back = ""
	}
	return a.redirect(filesURL(back), s, "", a.filesMsg(r, err)), nil
}

// POST /portal/files/upload
func (a *App) portalFilesUpload(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, osUser, err := a.filesUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	if osUser == "" {
		return a.redirect("/portal", s, "", filesT(r, a, "文件功能暂不可用。", "Files are not available for your account.")), nil
	}
	dir := filesDir(r.URL.Query().Get("p"))
	back := filesURL(dir)
	want := s.Str("csrf")
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<30)
	mr, err := r.MultipartReader()
	if err != nil {
		return a.redirect(back, s, "", filesT(r, a, "请选择要上传的文件。", "Choose the files to upload.")), nil
	}
	csrfOK := false
	var saved []string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return a.redirect(back, s, "", filesT(r, a, "上传中断，请重试。", "Upload interrupted. Try again.")), nil
		}
		if part.FormName() == "csrf" && part.FileName() == "" {
			got, _ := io.ReadAll(io.LimitReader(part, 256))
			csrfOK = want != "" && subtle.ConstantTimeCompare(got, []byte(want)) == 1
			continue
		}
		if part.FormName() != "files" || part.FileName() == "" {
			continue
		}
		if !csrfOK {
			return nil, errPermission{"页面已过期，请刷新后重试"}
		}
		name := path.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		var out bytes.Buffer
		c, cancel := context.WithTimeout(r.Context(), time.Hour)
		err = a.WorkspaceFiles.Run(c, []string{"--os-user", osUser, "--op", "put", "--path", dir, "--name", name}, part, &out)
		cancel()
		if err != nil {
			msg := a.filesMsg(r, err)
			if len(saved) > 0 {
				msg = fmt.Sprintf(filesT(r, a, "已上传 %d 个文件；%s 没有上传：%s", "%d file(s) uploaded; %s was not uploaded: %s"), len(saved), name, msg)
			}
			return a.redirect(back, s, "", msg), nil
		}
		var res struct{ Name string }
		_ = json.Unmarshal(out.Bytes(), &res)
		saved = append(saved, res.Name)
	}
	if !csrfOK {
		return nil, errPermission{"页面已过期，请刷新后重试"}
	}
	if len(saved) == 0 {
		return a.redirect(back, s, "", filesT(r, a, "请选择要上传的文件。", "Choose the files to upload.")), nil
	}
	return a.redirect(back, s, fmt.Sprintf(filesT(r, a, "已上传 %d 个文件。", "%d file(s) uploaded."), len(saved)), ""), nil
}

func filesT(r *http.Request, a *App, zh, en string) string {
	if a.lang(r) == "en" {
		return en
	}
	return zh
}
