package instanceweb

import "openwises/platform/internal/legacybrand"

// Desktop consent and device pages (fix 2026-11-12): both templates filled
// the "content" block, which the portal layout never renders, so the
// Python pages and the goldens recorded from them were empty below the top
// bar. They now fill "portal_body". Each scenario gains exactly the page
// body; nothing else changes. Consent tokens appear in their normalized
// <desk-signed ...> form, which the golden normalizer leaves as is.
func init() {
	goldenScenarioDivergences["golden_desk.json"] = map[string][][2]string{
		"desk_authorize_alice_en_scopes": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="card" style="max-width:600px;margin:24px auto">
<h1>Connect desktop app</h1>
<p>https://node.example.invalid</p>
<p>Authorize this app to access your account on this site.</p>
<ul><li>账号信息</li><li>远程工作区权限</li></ul>
<p class="notice-danger">Continue only if you just started this connection in your desktop app.</p>
<form method="post" action="/portal/desktop/authorize">
<input type="hidden" name="csrf" value="alicecsrf"><input type="hidden" name="consent" value="<desk-signed {"params":{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","state":"state_ssssssssssssssssssss","code_challenge":"QQPwZB2MEVux9iK0oxcjr1lHYoU2l_UqfWFqn9kZ2kY","code_challenge_method":"S256","dpop_jkt":"GRQHQefIEZMsVTQM7yITdt3uN59316LeASKxvAi2x9k","scope":"workspace:remote profile profile"},"uid":1,"csrf":"4a63e912a585de80b4713d23a200641bf3369d1571f64774c086ef098add49e6","consent_id":"tok2x24_________________________"} ts=at8CQA>">
<button class="btn" name="action" value="allow">Allow connection</button>
<button class="btn btn-secondary" name="action" value="deny">Cancel</button>
</form></div>

      
<footer class`}},
		"desk_authorize_alice_flash": {{`    <div class="alert alert-ok">已保存 &lt;ok&gt;</div>
      
      
<footer class`, `    <div class="alert alert-ok">已保存 &lt;ok&gt;</div>
      
<div class="card" style="max-width:600px;margin:24px auto">
<h1>Connect desktop app</h1>
<p>https://node.example.invalid</p>
<p>Authorize this app to access your account on this site.</p>
<ul><li>套餐内的 AI 使用权限</li><li>套餐状态</li><li>账号信息</li></ul>
<p class="notice-danger">Continue only if you just started this connection in your desktop app.</p>
<form method="post" action="/portal/desktop/authorize">
<input type="hidden" name="csrf" value="alicecsrf"><input type="hidden" name="consent" value="<desk-signed {"params":{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","state":"state_ssssssssssssssssssss","code_challenge":"QQPwZB2MEVux9iK0oxcjr1lHYoU2l_UqfWFqn9kZ2kY","code_challenge_method":"S256","dpop_jkt":"GRQHQefIEZMsVTQM7yITdt3uN59316LeASKxvAi2x9k"},"uid":1,"csrf":"4a63e912a585de80b4713d23a200641bf3369d1571f64774c086ef098add49e6","consent_id":"tok2x24_________________________"} ts=at8CQA>">
<button class="btn" name="action" value="allow">Allow connection</button>
<button class="btn btn-secondary" name="action" value="deny">Cancel</button>
</form></div>

      
<footer class`}},
		"desk_authorize_alice_nocsrf": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="card" style="max-width:600px;margin:24px auto">
<h1>Connect desktop app</h1>
<p>https://node.example.invalid</p>
<p>Authorize this app to access your account on this site.</p>
<ul><li>套餐内的 AI 使用权限</li><li>套餐状态</li><li>账号信息</li></ul>
<p class="notice-danger">Continue only if you just started this connection in your desktop app.</p>
<form method="post" action="/portal/desktop/authorize">
<input type="hidden" name="csrf" value="tok1x24_________________________"><input type="hidden" name="consent" value="<desk-signed {"params":{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","state":"state_ssssssssssssssssssss","code_challenge":"QQPwZB2MEVux9iK0oxcjr1lHYoU2l_UqfWFqn9kZ2kY","code_challenge_method":"S256","dpop_jkt":"GRQHQefIEZMsVTQM7yITdt3uN59316LeASKxvAi2x9k"},"uid":1,"csrf":"ea0050f84fdab27f30cdbad340328aa12afd098da2bb57b0f67bcd93e0fa0af9","consent_id":"tok2x24_________________________"} ts=at8CQA>">
<button class="btn" name="action" value="allow">Allow connection</button>
<button class="btn btn-secondary" name="action" value="deny">Cancel</button>
</form></div>

      
<footer class`}},
		"desk_authorize_alice_zh": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="card" style="max-width:600px;margin:24px auto">
<h1>连接桌面客户端</h1>
<p>https://node.example.invalid</p>
<p>允许客户端连接你在本站的账号。其他站点的账号和套餐互不共享。</p>
<ul><li>套餐内的 AI 使用权限</li><li>套餐状态</li><li>账号信息</li></ul>
<p class="notice-danger">仅在你刚从桌面客户端发起连接时继续。</p>
<form method="post" action="/portal/desktop/authorize">
<input type="hidden" name="csrf" value="alicecsrf"><input type="hidden" name="consent" value="<desk-signed {"params":{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","state":"state_ssssssssssssssssssss","code_challenge":"QQPwZB2MEVux9iK0oxcjr1lHYoU2l_UqfWFqn9kZ2kY","code_challenge_method":"S256","dpop_jkt":"GRQHQefIEZMsVTQM7yITdt3uN59316LeASKxvAi2x9k"},"uid":1,"csrf":"4a63e912a585de80b4713d23a200641bf3369d1571f64774c086ef098add49e6","consent_id":"tok2x24_________________________"} ts=at8CQA>">
<button class="btn" name="action" value="allow">允许连接</button>
<button class="btn btn-secondary" name="action" value="deny">取消</button>
</form></div>

      
<footer class`}},
		"desk_authorize_bob_expired": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="card" style="max-width:600px;margin:24px auto">
<h1>连接桌面客户端</h1>
<p>https://node.example.invalid</p>
<p>允许客户端连接你在本站的账号。其他站点的账号和套餐互不共享。</p>
<ul><li>套餐内的 AI 使用权限</li><li>套餐状态</li><li>账号信息</li></ul>
<p class="notice-danger">仅在你刚从桌面客户端发起连接时继续。</p>
<form method="post" action="/portal/desktop/authorize">
<input type="hidden" name="csrf" value="bobcsrf"><input type="hidden" name="consent" value="<desk-signed {"params":{"client_id":"` + legacybrand.Word + `-desktop","redirect_uri":"com.` + legacybrand.Word + `.desktop:/connect","state":"state_ssssssssssssssssssss","code_challenge":"QQPwZB2MEVux9iK0oxcjr1lHYoU2l_UqfWFqn9kZ2kY","code_challenge_method":"S256","dpop_jkt":"GRQHQefIEZMsVTQM7yITdt3uN59316LeASKxvAi2x9k"},"uid":2,"csrf":"1ea0da40fdd3da3f98e19bf7aed70e8317ec126e4de529f542378ea5da1414ec","consent_id":"tok2x24_________________________"} ts=at8CQA>">
<button class="btn" name="action" value="allow">允许连接</button>
<button class="btn btn-secondary" name="action" value="deny">取消</button>
</form></div>

      
<footer class`}},
		"desk_devices_alice_en": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>Desktop connections</h1><p class="page-desc">Manage future Mac and Windows client connections to this site. Web access and Web IDE are unaffected.</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>Device</th><th>Status</th><th>Permissions</th><th>Created (UTC)</th><th>Expires (UTC)</th><th></th></tr></thead>
<tbody><tr>
<td><code>22222222-2222-4222-8222-222222222222</code></td>
<td>Connected</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:30</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/22222222-2222-4222-8222-222222222222/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>11111111-1111-4111-8111-111111111111</code></td>
<td>Awaiting connection</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:20</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/11111111-1111-4111-8111-111111111111/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>33333333-3333-4333-8333-333333333333</code></td>
<td>Revoked</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:10</td><td>2026-11-25 07:33:20</td>
<td></td>
</tr><tr>
<td><code>55555555-5555-4555-8555-555555555555</code></td>
<td>Expired</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:00</td><td>2026-10-26 07:33:19</td>
<td><form method="post" action="/portal/desktop/devices/55555555-5555-4555-8555-555555555555/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr></tbody></table></div>


<p><a href="/portal">Back to panel</a></p>

      
<footer class`}},
		"desk_devices_alice_zh": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>桌面连接</h1><p class="page-desc">管理未来 Mac、Windows 客户端与本站的连接，不影响现有网页或 Web IDE。</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>设备</th><th>状态</th><th>权限</th><th>创建时间（UTC）</th><th>到期时间（UTC）</th><th></th></tr></thead>
<tbody><tr>
<td><code>22222222-2222-4222-8222-222222222222</code></td>
<td>已连接</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:30</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/22222222-2222-4222-8222-222222222222/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >撤销</button></form></td>
</tr><tr>
<td><code>11111111-1111-4111-8111-111111111111</code></td>
<td>等待连接</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:20</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/11111111-1111-4111-8111-111111111111/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >撤销</button></form></td>
</tr><tr>
<td><code>33333333-3333-4333-8333-333333333333</code></td>
<td>已撤销</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:10</td><td>2026-11-25 07:33:20</td>
<td></td>
</tr><tr>
<td><code>55555555-5555-4555-8555-555555555555</code></td>
<td>已到期</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:00</td><td>2026-10-26 07:33:19</td>
<td><form method="post" action="/portal/desktop/devices/55555555-5555-4555-8555-555555555555/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >撤销</button></form></td>
</tr></tbody></table></div>


<p><a href="/portal">返回面板</a></p>

      
<footer class`}},
		"desk_devices_before": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>桌面连接</h1><p class="page-desc">管理未来 Mac、Windows 客户端与本站的连接，不影响现有网页或 Web IDE。</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>设备</th><th>状态</th><th>权限</th><th>创建时间（UTC）</th><th>到期时间（UTC）</th><th></th></tr></thead>
<tbody><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000001</code></td>
<td>等待连接</td><td>profile</td>
<td>2026-10-26 07:16:41</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000001/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >撤销</button></form></td>
</tr></tbody></table></div>


<p><a href="/portal">返回面板</a></p>

      
<footer class`}},
		"desk_devices_empty_cursor": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>Desktop connections</h1><p class="page-desc">Manage future Mac and Windows client connections to this site. Web access and Web IDE are unaffected.</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>Device</th><th>Status</th><th>Permissions</th><th>Created (UTC)</th><th>Expires (UTC)</th><th></th></tr></thead>
<tbody><tr>
<td><code>22222222-2222-4222-8222-222222222222</code></td>
<td>Connected</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:30</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/22222222-2222-4222-8222-222222222222/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>11111111-1111-4111-8111-111111111111</code></td>
<td>Awaiting connection</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:20</td><td>2026-11-25 07:33:20</td>
<td><form method="post" action="/portal/desktop/devices/11111111-1111-4111-8111-111111111111/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>33333333-3333-4333-8333-333333333333</code></td>
<td>Revoked</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:10</td><td>2026-11-25 07:33:20</td>
<td></td>
</tr><tr>
<td><code>55555555-5555-4555-8555-555555555555</code></td>
<td>Expired</td><td>ai:chat, billing, profile</td>
<td>2026-10-26 07:32:00</td><td>2026-10-26 07:33:19</td>
<td><form method="post" action="/portal/desktop/devices/55555555-5555-4555-8555-555555555555/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr></tbody></table></div>


<p><a href="/portal">Back to panel</a></p>

      
<footer class`}},
		"desk_devices_empty_flash": {{`    <div class="alert alert-ok">已保存 &lt;ok&gt;</div>
      
      
<footer class`, `    <div class="alert alert-ok">已保存 &lt;ok&gt;</div>
      
<div class="page-head"><h1>Desktop connections</h1><p class="page-desc">Manage future Mac and Windows client connections to this site. Web access and Web IDE are unaffected.</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>Device</th><th>Status</th><th>Permissions</th><th>Created (UTC)</th><th>Expires (UTC)</th><th></th></tr></thead>
<tbody><tr><td colspan="6">No devices on this page.</td></tr></tbody></table></div>


<p><a href="/portal">Back to panel</a></p>

      
<footer class`}},
		"desk_devices_many": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>Desktop connections</h1><p class="page-desc">Manage future Mac and Windows client connections to this site. Web access and Web IDE are unaffected.</p></div>



<div class="table-wrap"><table class="grid"><thead><tr><th>Device</th><th>Status</th><th>Permissions</th><th>Created (UTC)</th><th>Expires (UTC)</th><th></th></tr></thead>
<tbody><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000051</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:31</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000051/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000050</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:30</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000050/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000049</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:29</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000049/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000048</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:28</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000048/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000047</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:27</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000047/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000046</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:26</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000046/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000045</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:25</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000045/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000044</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:24</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000044/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000043</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:23</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000043/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000042</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:22</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000042/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000041</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:21</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000041/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000040</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:20</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000040/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000039</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:19</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000039/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000038</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:18</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000038/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000037</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:17</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000037/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000036</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:16</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000036/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000035</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:15</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000035/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000034</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:14</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000034/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000033</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:13</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000033/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000032</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:12</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000032/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000031</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:11</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000031/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000030</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:10</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000030/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000029</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:09</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000029/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000028</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:08</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000028/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000027</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:07</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000027/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000026</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:06</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000026/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000025</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:05</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000025/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000024</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:04</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000024/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000023</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:03</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000023/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000022</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:02</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000022/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000021</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:01</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000021/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000020</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:17:00</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000020/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000019</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:59</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000019/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000018</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:58</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000018/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000017</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:57</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000017/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000016</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:56</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000016/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000015</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:55</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000015/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000014</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:54</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000014/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000013</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:53</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000013/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000012</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:52</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000012/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000011</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:51</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000011/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000010</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:50</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000010/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000009</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:49</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000009/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000008</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:48</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000008/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000007</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:47</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000007/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000006</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:46</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000006/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000005</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:45</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000005/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000004</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:44</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000004/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000003</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:43</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000003/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr><tr>
<td><code>aaaaaaaa-0000-4000-8000-000000000002</code></td>
<td>Awaiting connection</td><td>profile</td>
<td>2026-10-26 07:16:42</td><td>2026-10-27 11:20:00</td>
<td><form method="post" action="/portal/desktop/devices/aaaaaaaa-0000-4000-8000-000000000002/revoke">
<input type="hidden" name="csrf" value="alicecsrf"><button class="btn btn-danger btn-sm" >Revoke</button></form></td>
</tr></tbody></table></div>
<p><a class="btn btn-secondary" href="/portal/desktop/devices?before=%5B1792999002%2C%22aaaaaaaa-0000-4000-8000-000000000002%22%5D">Next page</a></p>

<p><a href="/portal">Back to panel</a></p>

      
<footer class`}},
		"desk_devices_nosite": {{`>
    </div>
    <div class="content">
      
      
      
      
<footer class`, `>
    </div>
    <div class="content">
      
      
      
<div class="page-head"><h1>桌面连接</h1><p class="page-desc">管理未来 Mac、Windows 客户端与本站的连接，不影响现有网页或 Web IDE。</p></div>
<div class="alert alert-warn">桌面连接尚未完成部署配置，当前无法在此开启。</div>


<p><a href="/portal">返回面板</a></p>

      
<footer class`}},
	}
}
