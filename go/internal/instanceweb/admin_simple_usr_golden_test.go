package instanceweb

// The node admin, simple (admin_simple.go): the users page says that users
// come from openwises.com purchases instead of the create-user form, and the
// plans page links the main site. Scenario-scoped, generated from the
// Python goldens and reviewed; each pair must match in its scenario.
func init() {
	goldenScenarioDivergences["golden_usr.json"] = map[string][][2]string{
		"admin_list_en_plain": {{`<div><h1>Users</h1><p class="page-desc">Create users, assign plans, manage account status</p></div>
</div>

<div class="card">
  <div class="card-title">New User</div>
  <form method="post" action="/admin/users" id="new-user-form">
  <input type="hidden" name="csrf" value="admcsrf">
  <div class="form-grid">
    <div class="field"><label>Username (letters, numbers, underscore)</label><input class="input" type="text" name="username" placeholder="e.g. zhangsan" required></div>
    <div class="field"><label>Email (optional, for invitation email)</label><input class="input" type="text" name="email" placeholder="e.g. zhangsan@example.com"></div>
    <div class="field"><label>Plan</label><select class="input" name="plan_id" id="new-plan">
    <option value="1" data-ssh="1">Pro</option><option value="2" data-ssh="0">Basic</option><option value="3" data-ssh="0">Spare</option>
    </select></div>
    <div class="field"><label>Model group</label><select class="input" name="ugroup" id="new-ugroup">
    <option value="all">All</option>
    <option value="claude">Claude</option>
    <option value="openai">OpenAI</option>
    <option value="gemini">Gemini</option>
    </select>
    <p class="muted" id="claude-ssh-note" style="display:none;margin-top:6px">Claude must run on the server — SSH has been force-enabled</p></div>
  </div>
  
  <button class="btn btn-primary" type="submit">Create &amp; Generate Invitation Link</button>
  <span class="muted" style="margin-left:10px">Invitation link can only be used once; send it promptly.</span>
  </form>
</div>

<div class="card">
  <div class=`, `<div><h1>Users</h1><p class="page-desc">Everyone who can use this node.</p></div>
</div>

<div class="card" id="users-from-main-site"><p style="margin:0">Users appear here automatically after they buy on openwises.com. <a class="guide-link" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">Open My nodes on openwises.com ↗</a></p></div>

<div class="card">
  <div class=`}},
		"admin_list_query": {{`<div><h1>Users</h1><p class="page-desc">Create users, assign plans, manage account status</p></div>
</div>

<div class="card">
  <div class="card-title">New User</div>
  <form method="post" action="/admin/users" id="new-user-form">
  <input type="hidden" name="csrf" value="admcsrf">
  <div class="form-grid">
    <div class="field"><label>Username (letters, numbers, underscore)</label><input class="input" type="text" name="username" placeholder="e.g. zhangsan" required></div>
    <div class="field"><label>Email (optional, for invitation email)</label><input class="input" type="text" name="email" placeholder="e.g. zhangsan@example.com"></div>
    <div class="field"><label>Plan</label><select class="input" name="plan_id" id="new-plan">
    <option value="1" data-ssh="1">Pro</option><option value="2" data-ssh="0">Basic</option><option value="3" data-ssh="0">Spare</option>
    </select></div>
    <div class="field"><label>Model group</label><select class="input" name="ugroup" id="new-ugroup">
    <option value="all">All</option>
    <option value="claude">Claude</option>
    <option value="openai">OpenAI</option>
    <option value="gemini">Gemini</option>
    </select>
    <p class="muted" id="claude-ssh-note" style="display:none;margin-top:6px">Claude must run on the server — SSH has been force-enabled</p></div>
  </div>
  
  <div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="ssh_access" id="new-ssh" value="1" style="width:16px;height:16px"> SSH Access <span class="muted">(Enable SSH for this user (independent of plan))</span></label></div>
  <div class="field"><label>SSH <span id="pubkey-label">Public key (optional — user can submit after signing in)</span> <span id="pubkey-req-badge" class="badge badge-red" style="display:none">Required</span></label><textarea class="input" id="new-pubkey" name="pubkey" rows="3" placeholder="ssh-ed25519 AAAA..."></textarea>
  <p class="muted" style="margin-top:6px">Ask the user to generate it via &#34;Step 0&#34; on the portal home page, then paste the whole .pub line here. It must start with ssh-ed25519 / ssh-rsa / ecdsa.</p></div>
  
  <button class="btn btn-primary" type="submit">Create &amp; Generate Invitation Link</button>
  <span class="muted" style="margin-left:10px">Invitation link can only be used once; send it promptly.</span>
  </form>
</div>

<div class="card">
  <div class=`, `<div><h1>Users</h1><p class="page-desc">Everyone who can use this node.</p></div>
</div>

<div class="card" id="users-from-main-site"><p style="margin:0">Users appear here automatically after they buy on openwises.com. <a class="guide-link" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">Open My nodes on openwises.com ↗</a></p></div>

<div class="card">
  <div class=`}, {`td>
  </tr>
  
  </table></div>
</div>

<script>
(function(){
  var groupSel = document.getElementById('new-ugroup');
  var sshBox = document.getElementById('new-ssh');
  var claudeNote = document.getElementById('claude-ssh-note');
  var pkField = document.getElementById('new-pubkey');
  var pkBadge = document.getElementById('pubkey-req-badge');
  var pkLabel = document.getElementById('pubkey-label');
  var labelOptional = "Public key (optional — user can submit after signing in)";
  var errFormat = "Invalid SSH public key format; must start with ssh-ed25519 / ssh-rsa / ecdsa";
  // 公钥已改为可选：用户可在登录 portal 后自助提交
  if(pkBadge) pkBadge.style.display = 'none';
  if(pkLabel) pkLabel.textContent = labelOptional;
  if(pkField) pkField.required = false;
  function groupForcesSsh(){
    if(!groupSel) return false;
    var g = groupSel.value;
    return g === 'claude' || g === 'all';
  }
  function syncGroup(){
    var force = groupForcesSsh();
    if(sshBox){
      if(force){ sshBox.checked = true; sshBox.disabled = true; }
      else { sshBox.disabled = false; }
    }
    if(claudeNote) claudeNote.style.display = force ? '' : 'none';
  }
  if(groupSel){ groupSel.addEventListener('change', syncGroup); }
  syncGroup();
  var form = document.getElementById('new-user-form');
  if(form){ form.addEventListener('submit', function(e){
    if(sshBox && sshBox.disabled) sshBox.disabled = false; // 让强制勾选的值能提交
    // 填了公钥才校验格式
    if(pkField){
      var v = pkField.value.trim();
      if(v && !/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-(ssh-ed25519|ecdsa-sha2-[a-z0-9-]+)@openssh\.com)\s/.test(v)){
        e.preventDefault();
        alert(errFormat);
        pkField.focus();
      }
    }
  });}
})();
</script>


      
<footer class="ow-site-footer">`, `td>
  </tr>
  
  </table></div>
</div>



      
<footer class="ow-site-footer">`}},
		"admin_list_status": {{` <div><h1>用户</h1><p class="page-desc">创建用户、分配套餐、管理账户状态</p></div>
</div>

<div class="card">
  <div class="card-title">新建用户</div>
  <form method="post" action="/admin/users" id="new-user-form">
  <input type="hidden" name="csrf" value="admcsrf">
  <div class="form-grid">
    <div class="field"><label>用户名（字母数字下划线）</label><input class="input" type="text" name="username" placeholder="如 zhangsan" required></div>
    <div class="field"><label>邮箱（可选，用于发邀请邮件）</label><input class="input" type="text" name="email" placeholder="如 zhangsan@example.com"></div>
    <div class="field"><label>套餐</label><select class="input" name="plan_id" id="new-plan">
    <option value="1" data-ssh="1">Pro</option><option value="2" data-ssh="0">Basic</option><option value="3" data-ssh="0">Spare</option>
    </select></div>
    <div class="field"><label>模型分组</label><select class="input" name="ugroup" id="new-ugroup">
    <option value="all">全部</option>
    <option value="claude">Claude</option>
    <option value="openai">OpenAI</option>
    <option value="gemini">Gemini</option>
    </select>
    <p class="muted" id="claude-ssh-note" style="display:none;margin-top:6px">Claude 必须走服务器，已强制启用 SSH</p></div>
  </div>
  
  <div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="ssh_access" id="new-ssh" value="1" style="width:16px;height:16px"> SSH 权限 <span class="muted">(为该用户单独启用 SSH（独立于套餐）)</span></label></div>
  <div class="field"><label>SSH <span id="pubkey-label">公钥（可选，用户可在登录后自助提交）</span> <span id="pubkey-req-badge" class="badge badge-red" style="display:none">必填</span></label><textarea class="input" id="new-pubkey" name="pubkey" rows="3" placeholder="ssh-ed25519 AAAA..."></textarea>
  <p class="muted" style="margin-top:6px">让用户按面板首页「第 0 步」生成，把 .pub 文件整行内容贴到这里。格式必须以 ssh-ed25519 / ssh-rsa / ecdsa 开头。</p></div>
  
  <button class="btn btn-primary" type="submit">创建并生成邀请链接</button>
  <span class="muted" style="margin-left:10px">邀请链接在有效期内只能使用一次，请尽快发给对方。</span>
  </form>
</div>

<div class="card">
  <div class=`, ` <div><h1>用户</h1><p class="page-desc">可以使用本节点的人。</p></div>
</div>

<div class="card" id="users-from-main-site"><p style="margin:0">用户在 openwises.com 购买后自动出现在这里。 <a class="guide-link" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">打开主站「我的节点」 ↗</a></p></div>

<div class="card">
  <div class=`}, {`td>
  </tr>
  
  </table></div>
</div>

<script>
(function(){
  var groupSel = document.getElementById('new-ugroup');
  var sshBox = document.getElementById('new-ssh');
  var claudeNote = document.getElementById('claude-ssh-note');
  var pkField = document.getElementById('new-pubkey');
  var pkBadge = document.getElementById('pubkey-req-badge');
  var pkLabel = document.getElementById('pubkey-label');
  var labelOptional = "公钥（可选，用户可在登录后自助提交）";
  var errFormat = "SSH 公钥格式不对，应以 ssh-ed25519 / ssh-rsa / ecdsa 开头";
  // 公钥已改为可选：用户可在登录 portal 后自助提交
  if(pkBadge) pkBadge.style.display = 'none';
  if(pkLabel) pkLabel.textContent = labelOptional;
  if(pkField) pkField.required = false;
  function groupForcesSsh(){
    if(!groupSel) return false;
    var g = groupSel.value;
    return g === 'claude' || g === 'all';
  }
  function syncGroup(){
    var force = groupForcesSsh();
    if(sshBox){
      if(force){ sshBox.checked = true; sshBox.disabled = true; }
      else { sshBox.disabled = false; }
    }
    if(claudeNote) claudeNote.style.display = force ? '' : 'none';
  }
  if(groupSel){ groupSel.addEventListener('change', syncGroup); }
  syncGroup();
  var form = document.getElementById('new-user-form');
  if(form){ form.addEventListener('submit', function(e){
    if(sshBox && sshBox.disabled) sshBox.disabled = false; // 让强制勾选的值能提交
    // 填了公钥才校验格式
    if(pkField){
      var v = pkField.value.trim();
      if(v && !/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-(ssh-ed25519|ecdsa-sha2-[a-z0-9-]+)@openssh\.com)\s/.test(v)){
        e.preventDefault();
        alert(errFormat);
        pkField.focus();
      }
    }
  });}
})();
</script>


      
<footer class="ow-site-footer">`, `td>
  </tr>
  
  </table></div>
</div>



      
<footer class="ow-site-footer">`}},
		"admin_list_zh": {{` <div><h1>用户</h1><p class="page-desc">创建用户、分配套餐、管理账户状态</p></div>
</div>

<div class="card">
  <div class="card-title">新建用户</div>
  <form method="post" action="/admin/users" id="new-user-form">
  <input type="hidden" name="csrf" value="admcsrf">
  <div class="form-grid">
    <div class="field"><label>用户名（字母数字下划线）</label><input class="input" type="text" name="username" placeholder="如 zhangsan" required></div>
    <div class="field"><label>邮箱（可选，用于发邀请邮件）</label><input class="input" type="text" name="email" placeholder="如 zhangsan@example.com"></div>
    <div class="field"><label>套餐</label><select class="input" name="plan_id" id="new-plan">
    <option value="1" data-ssh="1">Pro</option><option value="2" data-ssh="0">Basic</option><option value="3" data-ssh="0">Spare</option>
    </select></div>
    <div class="field"><label>模型分组</label><select class="input" name="ugroup" id="new-ugroup">
    <option value="all">全部</option>
    <option value="claude">Claude</option>
    <option value="openai">OpenAI</option>
    <option value="gemini">Gemini</option>
    </select>
    <p class="muted" id="claude-ssh-note" style="display:none;margin-top:6px">Claude 必须走服务器，已强制启用 SSH</p></div>
  </div>
  
  <div class="field"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" name="ssh_access" id="new-ssh" value="1" style="width:16px;height:16px"> SSH 权限 <span class="muted">(为该用户单独启用 SSH（独立于套餐）)</span></label></div>
  <div class="field"><label>SSH <span id="pubkey-label">公钥（可选，用户可在登录后自助提交）</span> <span id="pubkey-req-badge" class="badge badge-red" style="display:none">必填</span></label><textarea class="input" id="new-pubkey" name="pubkey" rows="3" placeholder="ssh-ed25519 AAAA..."></textarea>
  <p class="muted" style="margin-top:6px">让用户按面板首页「第 0 步」生成，把 .pub 文件整行内容贴到这里。格式必须以 ssh-ed25519 / ssh-rsa / ecdsa 开头。</p></div>
  
  <button class="btn btn-primary" type="submit">创建并生成邀请链接</button>
  <span class="muted" style="margin-left:10px">邀请链接在有效期内只能使用一次，请尽快发给对方。</span>
  </form>
</div>

<div class="card">
  <div class=`, ` <div><h1>用户</h1><p class="page-desc">可以使用本节点的人。</p></div>
</div>

<div class="card" id="users-from-main-site"><p style="margin:0">用户在 openwises.com 购买后自动出现在这里。 <a class="guide-link" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">打开主站「我的节点」 ↗</a></p></div>

<div class="card">
  <div class=`}, {`td>
  </tr>
  
  </table></div>
</div>

<script>
(function(){
  var groupSel = document.getElementById('new-ugroup');
  var sshBox = document.getElementById('new-ssh');
  var claudeNote = document.getElementById('claude-ssh-note');
  var pkField = document.getElementById('new-pubkey');
  var pkBadge = document.getElementById('pubkey-req-badge');
  var pkLabel = document.getElementById('pubkey-label');
  var labelOptional = "公钥（可选，用户可在登录后自助提交）";
  var errFormat = "SSH 公钥格式不对，应以 ssh-ed25519 / ssh-rsa / ecdsa 开头";
  // 公钥已改为可选：用户可在登录 portal 后自助提交
  if(pkBadge) pkBadge.style.display = 'none';
  if(pkLabel) pkLabel.textContent = labelOptional;
  if(pkField) pkField.required = false;
  function groupForcesSsh(){
    if(!groupSel) return false;
    var g = groupSel.value;
    return g === 'claude' || g === 'all';
  }
  function syncGroup(){
    var force = groupForcesSsh();
    if(sshBox){
      if(force){ sshBox.checked = true; sshBox.disabled = true; }
      else { sshBox.disabled = false; }
    }
    if(claudeNote) claudeNote.style.display = force ? '' : 'none';
  }
  if(groupSel){ groupSel.addEventListener('change', syncGroup); }
  syncGroup();
  var form = document.getElementById('new-user-form');
  if(form){ form.addEventListener('submit', function(e){
    if(sshBox && sshBox.disabled) sshBox.disabled = false; // 让强制勾选的值能提交
    // 填了公钥才校验格式
    if(pkField){
      var v = pkField.value.trim();
      if(v && !/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-(ssh-ed25519|ecdsa-sha2-[a-z0-9-]+)@openssh\.com)\s/.test(v)){
        e.preventDefault();
        alert(errFormat);
        pkField.focus();
      }
    }
  });}
})();
</script>


      
<footer class="ow-site-footer">`, `td>
  </tr>
  
  </table></div>
</div>



      
<footer class="ow-site-footer">`}},
		"plans_edit_en": {{`h1>Plans</h1><p class="page-desc">Plans define usage limits; auto-sync to gateway on save</p></div>
</div>

<div class="card">
  <di`, `h1>Plans</h1><p class="page-desc">Plans are managed on openwises.com. Here you can only adjust usage limits.</p></div>
  <div><a class="btn btn-primary" id="plans-main-site" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">Manage plans on openwises.com ↗</a></div>
</div>

<div class="card">
  <di`}},
		"plans_edit_pro_zh": {{`div><h1>套餐</h1><p class="page-desc">套餐定义用量上限，保存后自动同步到网关</p></div>
</div>

<div class="card">
  <di`, `div><h1>套餐</h1><p class="page-desc">套餐在 openwises.com 管理，这里只调整用量上限。</p></div>
  <div><a class="btn btn-primary" id="plans-main-site" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">去主站管理套餐 ↗</a></div>
</div>

<div class="card">
  <di`}},
		"plans_zh": {{`div><h1>套餐</h1><p class="page-desc">套餐定义用量上限，保存后自动同步到网关</p></div>
</div>

<div class="card">
  <di`, `div><h1>套餐</h1><p class="page-desc">套餐在 openwises.com 管理，这里只调整用量上限。</p></div>
  <div><a class="btn btn-primary" id="plans-main-site" href="https://openwises.com/account#nodes" target="_blank" rel="noopener">去主站管理套餐 ↗</a></div>
</div>

<div class="card">
  <di`}},
	}
}
