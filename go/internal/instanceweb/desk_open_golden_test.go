package instanceweb

// Desktop open button (owner 2026-11-12): a logged-in buyer sees
// 「在 OpenWises Desktop 中打开」 on the portal home, next to the web IDE and
// in the desktop tab, plus a download link. The pairs are scoped to one
// golden scenario each because the same anchors appear on portal pages
// without a desktop launch link. Generated from the Python goldens and
// reviewed; each pair must match in its scenario.

const (
	deskGuideEnLaunchNew = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises Desktop</div>
  <p>The OpenWises desktop app for AI chat and your service sites on your computer.</p>
  <p class="desktop-open-actions"><a class="btn btn-primary" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">Open in OpenWises Desktop</a><a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">Not installed yet? Download the desktop app</a></p>
  <p>The app opens; then approve the connection in your browser. Newer desktop app: sign in with your openwises.com account and pick this node under Connect.</p>
`
	deskGuideEnLaunchOld = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises desktop app <span class="badge badge-amber">In development</span></div>
  <p>Developed by OpenWises for AI conversations and switching between your service sites on your computer. A production installer is not released yet; use the browser workspace for now.</p>
  <p><a class="guide-link" href="/portal#web-guide" target="_blank" rel="noopener">Use in your browser ↗</a></p>
  <p><a class="btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">Connect installed development client</a></p>
  <p>Open the client, then approve this site in your browser. AI chat does not require SSH; remote files do.</p>
`
	deskGuideEnOffNew = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises Desktop</div>
  <p>The OpenWises desktop app for AI chat and your service sites on your computer.</p>
  <p>This site has not turned on desktop connections yet. Ask the site administrator. <a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">Not installed yet? Download the desktop app</a></p>
`
	deskGuideEnOffOld = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises desktop app <span class="badge badge-amber">In development</span></div>
  <p>Developed by OpenWises for AI conversations and switching between your service sites on your computer. A production installer is not released yet; use the browser workspace for now.</p>
  <p><a class="guide-link" href="/portal#web-guide" target="_blank" rel="noopener">Use in your browser ↗</a></p>
  
`
	deskGuideZhLaunchNew = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises Desktop</div>
  <p>OpenWises 桌面端：在自己电脑上进行 AI 对话、切换已连接的服务站点。</p>
  <p class="desktop-open-actions"><a class="btn btn-primary" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">在 OpenWises Desktop 中打开</a><a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">还没安装？下载桌面端</a></p>
  <p>桌面端打开后，回到浏览器确认连接。新版桌面端：用 openwises.com 账号登录，在「连接」里选本节点。</p>
`
	deskGuideZhLaunchOld = `<div class="card" id="desktop-guide">
  <div class="card-title">平台自研客户端 <span class="badge badge-amber">开发中</span></div>
  <p>平台自主研发的桌面客户端，适合在自己电脑上进行 AI 对话、切换已连接的服务站点。正式安装包尚未发布，目前可先使用浏览器工作台。</p>
  <p><a class="guide-link" href="/portal#web-guide" target="_blank" rel="noopener">浏览器直接用 ↗</a></p>
  <p><a class="btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">连接已安装的开发版客户端</a></p>
  <p>客户端打开后，在浏览器确认连接本站。AI 对话不要求 SSH；访问远程文件时才需要。</p>
`
	deskGuideZhOffNew = `<div class="card" id="desktop-guide">
  <div class="card-title">OpenWises Desktop</div>
  <p>OpenWises 桌面端：在自己电脑上进行 AI 对话、切换已连接的服务站点。</p>
  <p>本站还没开启桌面端连接，请联系站点管理员。 <a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">还没安装？下载桌面端</a></p>
`
	deskGuideZhOffOld = `<div class="card" id="desktop-guide">
  <div class="card-title">平台自研客户端 <span class="badge badge-amber">开发中</span></div>
  <p>平台自主研发的桌面客户端，适合在自己电脑上进行 AI 对话、切换已连接的服务站点。正式安装包尚未发布，目前可先使用浏览器工作台。</p>
  <p><a class="guide-link" href="/portal#web-guide" target="_blank" rel="noopener">浏览器直接用 ↗</a></p>
  
`
	deskIDEButtonEnNew = `</a> <a class="btn btn-secondary" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">Open in OpenWises Desktop</a><span class="completion-note">`
	deskIDEButtonEnOld = `</a><span class="completion-note">`
	deskIDEButtonZhNew = `</a> <a class="btn btn-secondary" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">在 OpenWises Desktop 中打开</a><span class="completion-note">`
	deskIDEButtonZhOld = `</a><span class="completion-note">`
	deskOpenCardEnNew  = `<section class="card desktop-open" id="desktop-open" aria-label="OpenWises Desktop"><div class="card-title">OpenWises Desktop</div><p>Use this site in the desktop app: click the button, the app opens, then approve the connection in your browser.</p><p class="desktop-open-actions"><a class="btn btn-primary" id="desktop-open-btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">Open in OpenWises Desktop</a><a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">Not installed yet? Download the desktop app</a></p><p class="muted">Newer desktop app: after it opens, sign in with your openwises.com account and pick this node under Connect.</p></section>
<style>.desktop-open-actions{display:flex;flex-wrap:wrap;align-items:center;gap:12px 20px}</style>
<div class="usage-intro" id="usage-choice">`
	deskOpenCardEnOld = `<div class="usage-intro" id="usage-choice">`
	deskOpenCardZhNew = `<section class="card desktop-open" id="desktop-open" aria-label="OpenWises Desktop"><div class="card-title">OpenWises Desktop</div><p>在桌面端使用本站：点下面的按钮，桌面端会打开，再回到浏览器确认连接。</p><p class="desktop-open-actions"><a class="btn btn-primary" id="desktop-open-btn" href="openwises://connect?site=https%3A%2F%2Fnode.example.invalid">在 OpenWises Desktop 中打开</a><a class="guide-link desktop-download" href="https://openwises.com/desktop/" target="_blank" rel="noopener">还没安装？下载桌面端</a></p><p class="muted">新版桌面端：打开后用 openwises.com 账号登录，在「连接」里选本节点。</p></section>
<style>.desktop-open-actions{display:flex;flex-wrap:wrap;align-items:center;gap:12px 20px}</style>
<div class="usage-intro" id="usage-choice">`
	deskOpenCardZhOld = `<div class="usage-intro" id="usage-choice">`
)

var goldenScenarioDivergences = map[string]map[string][][2]string{
	"golden.json": {
		"portal_alice_en_flash":  {{deskGuideEnOffOld, deskGuideEnOffNew}},
		"portal_alice_ssh_world": {{deskGuideEnLaunchOld, deskGuideEnLaunchNew}, {deskOpenCardEnOld, deskOpenCardEnNew}},
		"portal_alice_zh":        {{deskGuideZhOffOld, deskGuideZhOffNew}},
		"portal_bob_expired_en":  {{deskGuideEnOffOld, deskGuideEnOffNew}},
		"portal_bob_expired_zh":  {{deskGuideZhOffOld, deskGuideZhOffNew}},
		"portal_erin_ssh_ide_en": {{deskGuideEnLaunchOld, deskGuideEnLaunchNew}, {deskOpenCardEnOld, deskOpenCardEnNew}, {deskIDEButtonEnOld, deskIDEButtonEnNew}},
		"portal_erin_ssh_ide_zh": {{deskGuideZhLaunchOld, deskGuideZhLaunchNew}, {deskOpenCardZhOld, deskOpenCardZhNew}, {deskIDEButtonZhOld, deskIDEButtonZhNew}},
	},
}
