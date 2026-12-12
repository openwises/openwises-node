package instanceweb

import (
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// goldenDivergences lists every intentional, user-visible difference from
// the Python instance (human decision 2026-11-08: user-visible legacy-brand
// names become OpenWises in Go). The Python-generated expectation is
// rewritten with these exact pairs before comparison, for the scenario
// body and recorded side calls only. Each pair must match at least once,
// so a stale entry fails loudly. Keep go/fixtures/README.md in sync.
var goldenDivergences = map[string][][2]string{
	// IDE file transfer guide (owner 2026-11-11, 11-14: visible 上传/下载
	// buttons, folder = zip): paste, drag, upload, download, save.
	"golden.json": {
		{`<tr><th scope="row">保存</th><td>Ctrl+S（Mac：Cmd+S），文件保存在服务器。</td></tr>
<tr><th scope="row">上传</th><td>右键文件列表 → 上传…选择文件，或将本机文件拖入左侧文件列表。</td></tr>
<tr><th scope="row">文件夹</th><td>上传选择器只能选文件。把整个文件夹拖入文件列表，或先建好文件夹结构、再把文件逐个上传到对应文件夹。</td></tr>
<tr><th scope="row">下载</th><td>右键文件 → 下载。</td></tr>`,
			`<tr><th scope="row">粘贴</th><td>截图后在 Markdown 文件里按 Ctrl+V（Mac：Cmd+V），图片自动保存到工作区并插入链接。在左侧文件列表选中文件夹再按 Ctrl+V，可粘贴截图或本机复制的文件（视浏览器而定，不行就拖入）。</td></tr>
<tr><th scope="row">拖入</th><td>把本机文件或整个文件夹拖入左侧文件列表即上传，大文件（100 MB 以上）也可以。图片拖进 Markdown 编辑区时按住 Shift 再松开，即保存并插入链接。</td></tr>
<tr><th scope="row">上传</th><td>在工作台里点文件列表顶部的「上传」按钮（或右键 → 上传…）选择文件；文件夹请拖入。</td></tr>
<tr><th scope="row">下载</th><td>在工作台里选中文件或文件夹，点文件列表顶部的「下载」按钮。文件夹会打包成一个 zip 下载。</td></tr>
<tr><th scope="row">保存</th><td>Ctrl+S（Mac：Cmd+S），文件保存在服务器。</td></tr>`},
		{`<tr><th scope="row">Save</th><td>Ctrl+S (Mac: Cmd+S). Files stay on the server.</td></tr>
<tr><th scope="row">Upload</th><td>Right-click the file list → Upload… to pick files. Drag a local file into the left-hand file list to upload it directly.</td></tr>
<tr><th scope="row">Folders</th><td>The Upload picker accepts files only. Drag a whole folder into the file list, or create the folder structure first and upload files into each folder.</td></tr>
<tr><th scope="row">Download</th><td>Right-click a file → Download.</td></tr>`,
			`<tr><th scope="row">Paste</th><td>After a screenshot, press Ctrl+V (Mac: Cmd+V) in a Markdown file: the image is saved to the workspace and a link is inserted. Select a folder in the file list and press Ctrl+V to paste a screenshot or files copied on your computer (browser-dependent; drag them in if nothing happens).</td></tr>
<tr><th scope="row">Drag</th><td>Drag files or whole folders from your computer into the file list to upload them; large files (100 MB+) work. Hold Shift while dropping an image into a Markdown editor to save it and insert a link.</td></tr>
<tr><th scope="row">Upload</th><td>In the workspace, click the Upload button at the top of the file list (or right-click → Upload…) to pick files; drag folders in instead.</td></tr>
<tr><th scope="row">Download</th><td>In the workspace, select a file or folder, then click the Download button at the top of the file list. A folder downloads as one .zip file.</td></tr>
<tr><th scope="row">Save</th><td>Ctrl+S (Mac: Cmd+S). Files stay on the server.</td></tr>`},
		// Folder sync now through OpenWises Desktop (owner 2026-11-14 plan A).
		{`<p class="muted">暂不支持本机文件夹自动同步。</p>`, `<p class="muted">让电脑上的文件夹和这个工作区自动同步：在 OpenWises 桌面端打开这个订阅，点「同步」页，选择文件夹即可。连接密钥由桌面端自动登记。 <a class="guide-link" href="https://openwises.com/desktop/" target="_blank" rel="noopener">下载桌面端 ↗</a></p>`},
		{`<p class="muted">Automatic local folder sync is not supported.</p>`, `<p class="muted">Keep a folder on your computer in sync with this workspace: in OpenWises Desktop, open this subscription, choose the Sync tab and pick a folder. The app sets up the connection key itself. <a class="guide-link" href="https://openwises.com/desktop/" target="_blank" rel="noopener">Download OpenWises Desktop ↗</a></p>`},
		// 本机 VS Code without SSH: no 「联系节点管理员」 (owner 2026-11-14).
		{`当前套餐没有 Remote-SSH 权限（从自己电脑连接服务器的权限）。需要此功能请联系官方，不要使用其他人的账号。`, `这个订阅暂不包含从电脑上的 VS Code 连接。可以用浏览器工作台或 OpenWises 桌面端。`},
		{`This plan has no Remote-SSH access. Use the API tab; ask your administrator about server access.`, `This subscription does not include a connection from VS Code on your computer. You can use the browser workspace or OpenWises Desktop.`},
		// 「在本机 VS Code 中打开」 one click above the manual Remote-SSH steps (owner 2026-11-14).
		{`仍在服务器。</p><div class="card" id="local-guide">`, `仍在服务器。</p><div class="card" id="vscode-oneclick"><div class="card-title">在本机 VS Code 中打开</div>
<p><a class="btn btn-primary" id="vscode-open-btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid&amp;open=vscode">在本机 VS Code 中打开</a></p>
<p class="muted">点一下即可：OpenWises桌面端自动完成连接设置，并在 VS Code 里打开你的工作区。不用配置，也不用开端口。需要电脑上有 VS Code 和 Remote - SSH 扩展。 <a class="guide-link" href="https://openwises.com/desktop/" target="_blank" rel="noopener">第一次：先安装OpenWises桌面端（一次） ↗</a></p>
<details><summary>手动设置（高级）</summary><div class="card" id="local-guide">`},
		{`每人仅使用自己的账号。</li></ol>
</div>`, `每人仅使用自己的账号。</li></ol>
</div></details></div>`},
		{`edit your server project from it.</p><div class="card" id="local-guide">`, `edit your server project from it.</p><div class="card" id="vscode-oneclick"><div class="card-title">Open in VS Code on this computer</div>
<p><a class="btn btn-primary" id="vscode-open-btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid&amp;open=vscode">Open in VS Code</a></p>
<p class="muted">One click:OpenWisesDesktop sets up the connection and opens VS Code in your workspace. Nothing to configure, no ports to open. Needs VS Code with the Remote - SSH extension. <a class="guide-link" href="https://openwises.com/desktop/" target="_blank" rel="noopener">First time: installOpenWisesDesktop (once) ↗</a></p>
<details><summary>Manual setup (advanced)</summary><div class="card" id="local-guide">`},
		{`another account’s key.</li></ol>
</div>`, `another account’s key.</li></ol>
</div></details></div>`},
		// Cloud IDE sign-in (owner 2026-11-11): the portal login says
		// 「记住我（60 天内免登录）」; the admin login keeps its label.
		{`> 记住我（60天免登录）</label><a href="/portal/forgot">`, `> 记住我（60 天内免登录）</label><a href="/portal/forgot">`},
	},
	// The live the pilot node Python (snapshot 8e9c927) already says OpenWises for the
	// passkey RP name, the mail User-Agent and the provisioning text, so the
	// goldens regenerated from it need no override. Keep this map for any
	// future intentional difference.
	//
	// #39 follow-up (owner 2026-11-11): the admin offer form gains a
	// 6-month subscription interval (platform checkout only). Exactly
	// one inserted <option>; everything else on the page is unchanged.
	"golden_adm.json": {
		{`<option value="month">Monthly</option><option value="year">`,
			`<option value="month">Monthly</option><option value="half_year">Every 6 months (platform checkout)</option><option value="year">`},
		{`<option value="month">每月</option><option value="year">`,
			`<option value="month">每月</option><option value="half_year">每6个月（平台收款）</option><option value="year">`},
	},
}

// goldenFormDivergences rewrites request form fields: 1.0.17 accepts all 8
// site languages on the profile, so the "bad language" case sends xx, not fr.
var goldenFormDivergences = map[string]map[string]map[string]string{
	"golden_acct.json": {"profile_save_bad_lang": {"language": "xx"}},
}

func applyDivergences(t *testing.T, file string, g *golden) {
	t.Helper()
	renameGoldenCookies(t, file, g)
	pairs := goldenDivergences[file]
	hits := make([]int, len(pairs))
	res := goldenRegexDivergences[file]
	reHits := make([]int, len(res))
	for i := range g.Scenarios {
		sc := &g.Scenarios[i]
		for k, v := range goldenFormDivergences[file][sc.Name] {
			sc.Form[k] = v
		}
		for j, p := range res {
			if n := len(p.re.FindAllStringIndex(sc.Body, -1)); n > 0 {
				reHits[j] += n
				sc.Body = p.re.ReplaceAllLiteralString(sc.Body, p.repl)
			}
		}
		for j, p := range pairs {
			if n := strings.Count(sc.Body, p[0]); n > 0 {
				hits[j] += n
				sc.Body = strings.ReplaceAll(sc.Body, p[0], p[1])
			}
		}
		// glossary: a seat buyer is 使用者, never 买家 (the
		// ops software-distribution pages keep 买家 for an order customer)
		if file != "golden_ops.json" {
			sc.Body = strings.ReplaceAll(sc.Body, "买家", "使用者")
			for k, v := range sc.ResponseHeaders {
				sc.ResponseHeaders[k] = strings.ReplaceAll(v, "买家", "使用者")
			}
		}
		// glossary: a seat buyer is 使用者, never 买家 (the
		// ops software-distribution pages keep 买家 for an order customer)
		if file != "golden_ops.json" {
			sc.Body = strings.ReplaceAll(sc.Body, "买家", "使用者")
			for k, v := range sc.ResponseHeaders {
				sc.ResponseHeaders[k] = strings.ReplaceAll(v, "买家", "使用者")
			}
		}
		// cookies changed on purpose (1.0.16: /lang/fr is a site language now)
		if c, ok := goldenCookieDivergences[file][sc.Name]; ok {
			sc.SetCookies = c
		}
		// headers added on purpose after the Python oracle (1.0.15 /healthz CORS)
		for k, v := range goldenHeaderDivergences[file][sc.Name] {
			if sc.ResponseHeaders == nil {
				sc.ResponseHeaders = map[string]string{}
			}
			sc.ResponseHeaders[k] = v
		}
		for _, p := range goldenScenarioDivergences[file][sc.Name] {
			if !strings.Contains(sc.Body, p[0]) {
				t.Fatalf("%s/%s: scenario divergence %q never matched", file, sc.Name, p[0])
			}
			sc.Body = strings.ReplaceAll(sc.Body, p[0], p[1])
		}
		if len(sc.SideCalls) > 0 {
			raw, _ := json.Marshal(sc.SideCalls)
			s := string(raw)
			for j, p := range pairs {
				// side calls are JSON-encoded: compare against the encoded pair
				ea, _ := json.Marshal(p[0])
				eb, _ := json.Marshal(p[1])
				a, b := strings.Trim(string(ea), `"`), strings.Trim(string(eb), `"`)
				if n := strings.Count(s, a); n > 0 {
					hits[j] += n
					s = strings.ReplaceAll(s, a, b)
				}
			}
			var out []map[string]any
			if err := json.Unmarshal([]byte(s), &out); err != nil {
				t.Fatal(err)
			}
			sc.SideCalls = out
		}
	}
	for j, p := range res {
		if reHits[j] == 0 {
			t.Fatalf("%s: regex divergence %q never matched; update goldenRegexDivergences", file, p.re)
		}
	}
	for j, p := range pairs {
		if hits[j] == 0 {
			t.Fatalf("%s: divergence %q never matched; update goldenDivergences", file, p[0])
		}
	}
	applyNodeSignIn(t, file, g)
}

// Workspace-only API access (owner 2026-11-11): every admin page's sidebar
// gains one link, /admin/api-access, right after the request log. Nothing
// else on those pages changes.
func init() {
	svg := `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"/><line x1="8" y1="20" x2="16" y2="20"/><line x1="12" y1="16" x2="12" y2="20"/></svg>`
	link := func(label string) string {
		return "      <a class=\"nav-link \" href=\"/admin/api-access\">" + svg + label + "</a>\n"
	}
	pairs := [][2]string{
		{">请求日志</a>\n", ">请求日志</a>\n" + link("API 调用来源")},
		{">Request Logs</a>\n", ">Request Logs</a>\n" + link("API access")},
	}
	for _, f := range []string{"golden_adm.json", "golden_desk.json", "golden_gwa.json", "golden_mdp.json",
		"golden_misc.json", "golden_ops.json", "golden_usr.json"} {
		goldenDivergences[f] = append(goldenDivergences[f], pairs...)
	}
}

// Desktop rename (owner 2026-11-11): the portal launch link uses the
// openwises scheme, the desktop profile type is openwises-desktop, and the
// desktop service info lists the accepted client pairs (renamed first).
func init() {
	goldenDivergences["golden.json"] = append(goldenDivergences["golden.json"],
		[2]string{`href="` + legacybrand.Word + `://connect?site=`, `href="openwises://connect?site=`})
	goldenDivergences["golden_desk.json"] = append(goldenDivergences["golden_desk.json"],
		[2]string{`"profile_type":"` + legacybrand.Word + `-desktop"`, `"profile_type":"openwises-desktop"`},
		[2]string{`"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","endpoints":`,
			`"client_id":"openwises-desktop","redirect_uri":"com.openwises.desktop:/connect","clients":[{"client_id":"openwises-desktop","redirect_uri":"com.openwises.desktop:/connect"},{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect"}],"endpoints":`})
}

// Mail settings rename (2026-11-13): the instance stores mail_provider
// openwises-mail and the openwises_mail_* keys (the Python oracle stored the
// pre-rename names; MigrateMailNames moves them once).
func init() {
	goldenDivergences["golden_adm.json"] = append(goldenDivergences["golden_adm.json"],
		[2]string{legacybrand.Word + `-mail`, `openwises-mail`},
		[2]string{legacybrand.Word + `_mail_`, `openwises_mail_`})
}

// goldenCookieRenames renames cookies in request headers, response headers
// and Set-Cookie lines (desktop pending-pairing cookie, owner 2026-11-11).
var goldenCookieRenames = map[string][2]string{
	"golden_desk.json": {legacybrand.Word + "_desktop_pending=", "openwises_desktop_pending="},
}

func renameGoldenCookies(t *testing.T, file string, g *golden) {
	t.Helper()
	p, ok := goldenCookieRenames[file]
	if !ok {
		return
	}
	hits := 0
	swap := func(v string) string {
		if n := strings.Count(v, p[0]); n > 0 {
			hits += n
			return strings.ReplaceAll(v, p[0], p[1])
		}
		return v
	}
	for i := range g.Scenarios {
		sc := &g.Scenarios[i]
		for k, v := range sc.Headers {
			sc.Headers[k] = swap(v)
		}
		for k, v := range sc.ResponseHeaders {
			sc.ResponseHeaders[k] = swap(v)
		}
		for j, v := range sc.SetCookies {
			sc.SetCookies[j] = swap(v)
		}
	}
	if hits == 0 {
		t.Fatalf("%s: cookie rename %q never matched", file, p[0])
	}
}

// 1.0.13 UX lint (owner 2026-11-21: no raw ids): 订阅与订单 names a
// subscription by its plan and drops the order-number column.
func init() {
	goldenDivergences["golden.json"] = append(goldenDivergences["golden.json"],
		[2]string{`<p>sub_1 · `, `<p>Pro · `},
		[2]string{`<p>sub_2 · `, `<p>Pro · `},
		[2]string{`<th>订单编号</th>`, ``},
		[2]string{`<th>Order</th>`, ``},
		[2]string{`<td>ord-b</td>`, ``},
		[2]string{`<td>ord-a</td>`, ``})
}

// 1.0.14: the API-key list says what it lists (owners read 「已配置上游 (0)」
// as "nothing configured" while two OAuth accounts existed).
func init() {
	goldenDivergences["golden_gwa.json"] = append(goldenDivergences["golden_gwa.json"],
		[2]string{`<div class="card-title">已配置上游 <span class="muted">`, `<div class="card-title">已配置的 API Key 上游 <span class="muted">`},
		[2]string{`<div class="card-title">Configured Upstreams <span class="muted">`, `<div class="card-title">Configured API-key upstreams <span class="muted">`},
		[2]string{`<div class="empty">暂无上游，请先在上方添加。</div>`, `<div class="empty">还没有 API Key 上游。Claude / Codex 登录账号在上方「上游席位」里。</div>`},
		[2]string{`<div class="empty">No upstreams yet, add one above.</div>`, `<div class="empty">No API-key upstreams yet. Claude / Codex sign-ins are listed under Upstream seats above.</div>`})
}

// goldenHeaderDivergences: response headers the Go web adds on purpose.
var goldenHeaderDivergences = map[string]map[string]map[string]string{
	// 1.0.15: the website 购买前检测 and Desktop time /healthz from the browser
	"golden.json": {"healthz": {"access-control-allow-origin": "*", "cache-control": "no-store"}},
}

// goldenCookieDivergences: Set-Cookie lists the Go web sends on purpose.
var goldenCookieDivergences = map[string]map[string][]string{
	// 1.0.16 (8 site languages): fr is kept as ui_lang, the
	// zh/en page language becomes English
	"golden.json": {"lang_unknown": {"lang=en; Max-Age=31536000; Path=/; SameSite=lax", "ui_lang=fr; Max-Age=31536000; Path=/; SameSite=lax"}},
}

// Phase A of the brand rename: the update feed User-Agent and the
// distribution form's default organisation use the OpenWises names.
func init() {
	goldenDivergences["golden_ops.json"] = append(goldenDivergences["golden_ops.json"],
		[2]string{legacybrand.Word + "-platform/", "openwises-platform/"},
		[2]string{`value="` + legacybrand.Word + `"`, `value="openwises"`})
}
