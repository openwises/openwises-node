#Requires -Version 5.1
# OpenWises node on a Windows PC: the signed OpenWises container (the same
# node.sh inside) under Docker Desktop (owner 2026-11-21: every node runs
# in Docker). The user center (「安装节点」 -> 「Windows 电脑」) shows one
# PowerShell line (as administrator) that downloads this file, checks its
# sha256 and runs it; OpenWises Desktop (「成为分享者 → 在这台电脑上部署
# 节点」) runs the same file the same way:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File ow-node-windows.ps1 -Code owi_<32 hex> [-InstallerSha256 <ignored>] [-Yes]
#   ... -CheckOnly        checks only, changes nothing, no administrator needed
#   ... (no -Code)        repairs an installed node (starts what is stopped)
#   ... -Update           the daily task: newer signed image -> new container
#   ... -AllowPower       with consent: no sleep / hibernate while plugged in
#                         (otherwise one note line, nothing changed)
#   ... -Uninstall -Yes   removes the node from this PC (after it was removed
#                         under 「我的节点」 in the user center); with
#                         -RemoveDocker also Docker Desktop when this script
#                         installed it
#
# Served by the centre with @ORIGIN@, @VERSION@ and, per architecture, the
# container tarball sha256 and image ids from the signed latest.json filled
# in, so the chain is: user-center page (https) -> this file's sha256 ->
# image tarball sha256 -> image id. Docker Desktop itself is a pinned
# version: sha256 below and Docker Inc's Authenticode signature.
#
# It never prompts. Exit codes: 0 done, 1 failed, 3 Windows restart needed
# (run the same command again after it), 4 an answer is needed (-Uninstall
# without -Yes), 6 Docker Desktop did not finish starting (OWRESUME docker;
# nothing used the install code, the same command continues).
#
# Every check prints one line: ✓ (fine), 已修复 / repaired (it was missing
# and this script fixed it), 跳过 / skipped (already done), 提示 / note,
# ✗ (cannot go on, with the reason). With OPENWISES_MACHINE=1 (set by
# OpenWises Desktop) each check also prints
#   OWCHECK <id> <ok|repaired|skipped|warn|failed> <english detail>
# and the confirmation link  OWLINK <url>; OPENWISES_LOG=<file> mirrors
# every shown line into that file (Desktop follows it when elevated).
#
# Steps: Windows 10 21H2+ / 11, 64-bit, memory, disk, virtualization,
# clock, network; WSL2 (Docker Desktop's engine runs there); Docker Desktop
# (installed when missing, started, set to start at sign-in); the image
# (downloaded, sha256 and id checked, loaded); the container (one data
# volume, restarts by itself); no sleep while plugged in (previous values
# kept for -Uninstall); a daily update task; then node.sh inside the
# container prints its own checks and the confirmation link.
# Docker Desktop runs only while a user is signed in to Windows: a PC that
# must restart unattended needs automatic sign-in.
# Saved as UTF-8 with BOM so Windows PowerShell 5.1 reads the Chinese text.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console installer: plain text for the person at the screen.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Write-Host also writes the Desktop log file.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'InstallerSha256', Justification = 'Accepted from older user-center commands.')]
[CmdletBinding()]
param(
    [string]$Code = '',
    [string]$InstallerSha256 = '',
    [switch]$CheckOnly,
    [switch]$Update,
    [switch]$Uninstall,
    [switch]$RemoveDocker,
    # The person agreed (OpenWises Desktop's consent box) that the PC does not
    # sleep or hibernate while plugged in; without it power is left alone.
    [Alias('allow-power')][switch]$AllowPower,
    [Alias('y')][switch]$Yes
)

# Continue, not Stop: Windows PowerShell 5.1 turns a native command's
# stderr (docker, wsl) into a terminating error under Stop. Native results
# are checked through exit codes, cmdlets through -ErrorAction Stop.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { $null = $_ }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Origin = '@ORIGIN@'
$Version = '@VERSION@'
$CtrSha = @{ 'amd64' = '@CTR_AMD64_SHA@'; 'arm64' = '@CTR_ARM64_SHA@' }
$CtrId = @{ 'amd64' = '@CTR_AMD64_ID@'; 'arm64' = '@CTR_ARM64_ID@' }
$Name = 'openwises-node'
$TaskStart = 'OpenWises Docker start'
$TaskUpdate = 'OpenWises node update'
$Machine = $env:OPENWISES_MACHINE -eq '1'
$LicenceUrl = 'https://www.docker.com/legal/docker-subscription-service-agreement/'
# Docker Desktop 4.99.0 (build 245822), Docker Inc's installer.
$DockerVersion = '4.99.0'
$DockerExe = @{
    'amd64' = @{ Url = 'https://desktop.docker.com/win/main/amd64/245822/Docker%20Desktop%20Installer.exe'; Sha256 = 'a5e299131c9c53d60f3f752b162078945eb5faf6eedcf0be20a214c6e6cea444' }
    'arm64' = @{ Url = 'https://desktop.docker.com/win/main/arm64/245822/Docker%20Desktop%20Installer.exe'; Sha256 = '312535365fda69082db216fe2828da09b1453b9e9b8beed8e45aea805cdcb7a5' }
}
# WSL app (Microsoft-signed MSI) for PCs where "wsl --update" cannot reach
# the Store (LTSC, Store blocked).
$WslMsi = @{
    'amd64' = @{ Url = 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi'; Sha256 = '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa' }
    'arm64' = @{ Url = 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.arm64.msi'; Sha256 = '0596d4e3f4df1d7c78eed39ac83576863a9fd663c90fac35f76ba7d2c8d79157' }
}

# OPENWISES_LOG: every shown line is also appended there (UTF-8).
$LogFile = $env:OPENWISES_LOG
function Write-Host {
    param([Parameter(Position = 0)][object]$Object = '', [ConsoleColor]$ForegroundColor = [ConsoleColor]::Gray)
    Microsoft.PowerShell.Utility\Write-Host $Object -ForegroundColor $ForegroundColor
    if ($LogFile) { [IO.File]::AppendAllText($LogFile, "$Object`n", (New-Object Text.UTF8Encoding($false))) }
}
# Machine mode (OPENWISES_MACHINE=1, OpenWises Desktop): check rows are only
#   OWCHECK <id> <status> <english detail><TAB><chinese detail>
# and two-language text becomes  OWSAY <中文><TAB><english>  so the app
# shows one language.
function Write-Both([string]$En, [string]$Zh) { if ($Machine) { Write-Host "OWSAY $Zh`t$En" } else { Write-Host $En; Write-Host $Zh } }
function Write-Line([string]$Text) {
    if ($Machine -and $Text -match '^(.*?) / ([^\x00-\x7F].*)$') { Write-Host "OWSAY $($Matches[2])`t$($Matches[1])" } else { Write-Host $Text }
}

# One line per check (see the header).
function Step([string]$Id, [string]$Status, [string]$En, [string]$Zh) {
    $mark = switch ($Status) {
        'ok' { '✓' } 'repaired' { '已修复 / repaired' } 'skipped' { '跳过 / skipped' }
        'warn' { '提示 / note' } default { '✗' }
    }
    $color = switch ($Status) { 'failed' { 'Red' } 'warn' { 'Yellow' } 'repaired' { 'Cyan' } default { 'Green' } }
    if ($Machine) { Write-Host ("OWCHECK {0} {1} {2}`t{3}" -f $Id, $Status, ($En -replace '[\r\n\t]+', ' '), ($Zh -replace '[\r\n\t]+', ' ')) }
    else { Write-Host ("[{0}] {1} / {2}" -f $mark, $Zh, $En) -ForegroundColor $color }
}
$script:Failed = $false
# A failed check: stop now (install) or list it and go on (-CheckOnly).
function Fail([string]$Id, [string]$En, [string]$Zh, [int]$ExitCode = 1) {
    Step $Id 'failed' $En $Zh
    if ($CheckOnly) { $script:Failed = $true; return }
    exit $ExitCode
}

$env:WSL_UTF8 = '1'
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" -replace "`0", '' }
    return , @($LASTEXITCODE, ($out -join "`n"))
}

$owDir = Join-Path $env:ProgramData 'OpenWises'
$powerFile = Join-Path $owDir 'power-before.json'
# What this script changed (so -Uninstall undoes only its own changes).
$stateFile = Join-Path $owDir 'changes.json'
function Get-Changes { try { return (Get-Content -Raw $stateFile -ErrorAction Stop | ConvertFrom-Json) } catch { return (New-Object psobject) } }
function Add-Change([string]$Key, $Value) {
    $c = Get-Changes
    $c | Add-Member -NotePropertyName $Key -NotePropertyValue $Value -Force
    $null = New-Item -ItemType Directory -Force -Path $owDir
    ($c | ConvertTo-Json -Depth 5) | Set-Content -Encoding UTF8 $stateFile
}
$selfCopy = Join-Path $owDir 'node-windows.ps1'
$dockerApp = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
$docker = Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$adminHint = @('Run PowerShell as administrator: right-click Start, choose Terminal (Admin) or Windows PowerShell (Admin), then paste the command again.', '请以管理员身份运行 PowerShell：右键「开始」，选「终端(管理员)」或「Windows PowerShell(管理员)」，再粘贴命令。')
$arch = switch ($(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE })) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { '' } }

function Test-Engine { if (-not (Test-Path $docker)) { return $false }; $null = & $docker info --format '{{.ServerVersion}}' 2>$null; return ($LASTEXITCODE -eq 0) }
# The engine counts as ready after three good answers in a row (right after
# Docker Desktop's first start it answers before it has settled).
function Test-EngineReady { for ($n = 1; $n -le 3; $n++) { if (-not (Test-Engine)) { return $false }; if ($n -lt 3) { Start-Sleep -Seconds 2 } }; return $true }
# One line of real error text for an OWCHECK detail (no codes, tokens, keys).
function Get-Scrubbed([string]$Text) {
    $t = ($Text -replace '[\r\n\t]+', ' ') -replace 'owi_[0-9a-f]{32}', 'owi_(hidden)' -replace '(?i)(token|password|secret|bearer|key)[=: ]+\S+', '$1=(hidden)'
    if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }
    return $t.Trim()
}
function Get-ImageId([string]$Ref) { $i = (& $docker image inspect --format '{{.Id}}' $Ref 2>$null); if ($LASTEXITCODE -ne 0) { return '' }; return ("$i".Trim() -replace '^sha256:', '') }
function Get-Ctr([string]$Fmt) { $v = (& $docker container inspect -f $Fmt $Name 2>$null); if ($LASTEXITCODE -ne 0) { return $null }; return "$v".Trim() }

# Docker Desktop is a Windows app: start it in the signed-in user's
# session through a task (works from an elevated or remote shell too).
# A logon task of this user that starts Docker Desktop (its window stays in
# the background): the fallback when Docker's own setting does not take, and
# the way to start it in the user's session from an elevated shell.
function Register-DockerStart {
    if (Get-ScheduledTask -TaskName $TaskStart -ErrorAction SilentlyContinue) { return $false }
    $a = New-ScheduledTaskAction -Execute $dockerApp
    $t = New-ScheduledTaskTrigger -AtLogOn -User $user
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    $p = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $null = Register-ScheduledTask -TaskName $TaskStart -Action $a -Trigger $t -Settings $s -Principal $p -Force -ErrorAction Stop
    return $true
}
function Start-DockerDesktop {
    try { $null = Register-DockerStart } catch { $null = $_ }
    Start-ScheduledTask -TaskName $TaskStart -ErrorAction SilentlyContinue
    # Up to 10 minutes; one progress line about every 30 s (same id: Desktop
    # updates that row in place).
    for ($i = 1; $i -le 150; $i++) {
        if (Test-EngineReady) { return $true }
        if ($i % 8 -eq 0) { $m = [int]($i * 4 / 60); Step 'docker-wait' 'warn' "Waiting for Docker to start ($m min)" "正在等待 Docker 启动（已 $m 分钟）" }
        Start-Sleep -Seconds 4
    }
    return $false
}

# Download to $Dest and check the sha256 (and, for an .exe/.msi, the signer).
# Resumable download into a stable cache (a re-run continues where it
# stopped), progress about every 10 %, sha256 (and signer) checked. Returns
# '' or a short reason with the real error text; the file is $Dest.
$cacheDir = Join-Path $owDir 'cache'
$curl = Join-Path $env:WINDIR 'System32\curl.exe'
function Get-Verified([string]$Url, [string]$Sha, [string]$Dest, [string]$Signer = '', [string]$Id = 'download') {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $Dest)
    $ok = { param($f) (Test-Path $f) -and ((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant() -eq $Sha.ToLowerInvariant()) }
    if (& $ok $Dest) { $why = '' } else {
        $part = "$Dest.part"; $err = "$Dest.err"; $why = ''
        for ($try = 1; $try -le 2; $try++) {
            $total = 0
            try { $h = Invoke-WebRequest -UseBasicParsing -Method Head -Uri $Url -TimeoutSec 20 -ErrorAction Stop; $total = [int64]$h.Headers['Content-Length'] } catch { $total = 0 }
            if (Test-Path $curl) {
                $retryAll = @(); if ((& $curl --help all 2>$null) -match 'retry-all-errors') { $retryAll = @('--retry-all-errors') }
                $cargs = @('-fL', '--proto', '=https', '--tlsv1.2', '--retry', '5') + $retryAll + @('--retry-delay', '3', '-C', '-', '-s', '-o', "`"$part`"", "`"$Url`"")
                $proc = Start-Process -FilePath $curl -ArgumentList $cargs -NoNewWindow -PassThru -RedirectStandardError $err
                $null = $proc.Handle  # keeps ExitCode readable (Windows PowerShell 5.1)
                $last = -10
                while (-not $proc.HasExited) {
                    if ($total -gt 0 -and (Test-Path $part)) {
                        $pct = [int]((Get-Item $part).Length * 100 / $total)
                        if ($pct -ge $last + 10) { $last = [int]([math]::Floor($pct / 10) * 10); Step "$Id-download" 'warn' "downloading: $last % of $([int]($total / 1MB)) MB" "正在下载：$last%（共 $([int]($total / 1MB)) MB）" }
                    }
                    Start-Sleep -Seconds 3
                }
                $proc.WaitForExit(); $rc = $proc.ExitCode
            } else {
                try { Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $part -ErrorAction Stop; $rc = 0 } catch { $rc = 1; $_.Exception.Message | Set-Content -Encoding UTF8 $err }
            }
            # 33: the cached part was already complete (no range left)
            if ($rc -eq 0 -or $rc -eq 33) {
                if (& $ok $part) { Move-Item -Force $part $Dest; break }
                Remove-Item -Force $part -ErrorAction SilentlyContinue
                $why = 'sha256 check failed'; if ($try -eq 1) { continue }; break
            }
            $why = "curl exit ${rc}: " + (Get-Scrubbed "$(Get-Content -Raw $err -ErrorAction SilentlyContinue)")
            break
        }
        Remove-Item -Force $err -ErrorAction SilentlyContinue
        if (-not (& $ok $Dest)) { if (-not $why) { $why = 'download' }; return $why }
    }
    if ($Signer) {
        $sig = Get-AuthenticodeSignature -LiteralPath $Dest
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $Signer) { Remove-Item -Force $Dest; return 'signature check failed' }
    }
    return ''
}

# The container (same options as the Linux container edition, no
# published port: buyers' Desktop reaches SSH through the node's own
# HTTPS address, so nothing is opened on this PC or the router).
# Owner API (node 1.0.15): OpenWises Desktop on this PC reads this key
# (OW_OWNER_KEY_FILE, readable by the current user only, never printed) and
# reaches the node on this PC's own loopback only (127.0.0.1:18768).
$OwnerKey = if ($env:OW_OWNER_KEY_FILE) { $env:OW_OWNER_KEY_FILE } else { Join-Path $env:LOCALAPPDATA 'OpenWises\owner-api.key' }
function Set-OwnerKey {
    try {
        if ((Test-Path -LiteralPath $OwnerKey) -and (Get-Item -LiteralPath $OwnerKey).Length -gt 0) { return $true }
        $dir = Split-Path -Parent $OwnerKey
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Force -Path $dir }
        $b = New-Object byte[] 32
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
        $k = [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $tmp = "$OwnerKey.tmp"
        [System.IO.File]::WriteAllText($tmp, $k, (New-Object System.Text.UTF8Encoding($false)))
        $null = & icacls $tmp /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(R,W)" 2>$null
        Move-Item -Force -LiteralPath $tmp -Destination $OwnerKey
        return $true
    } catch { return $false }
}
# One node per machine (node 1.0.18): only this hash enters the container, never the raw ids.
# sha256 hex of "openwises-node-machine:<machine-id>:<uuid>" (the Linux node.sh formula), with
# MachineGuid and Win32_ComputerSystemProduct.UUID, both lowercase.
function Get-OwMachineHash([string]$MachineId, [string]$Uuid) {
    if (-not ($MachineId + $Uuid)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("openwises-node-machine:${MachineId}:${Uuid}")) } finally { $sha.Dispose() }
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
}
function Get-OwHostMachine {
    $mid = ''; $uuid = ''
    try { $mid = ([string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid).Trim().ToLowerInvariant() } catch {}
    try { $uuid = ([string](Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop).UUID).Trim().ToLowerInvariant() } catch {}
    return (Get-OwMachineHash $mid $uuid)
}
function New-NodeContainer([string]$InstallCode) {
    $runArgs = @('run', '-d', '--name', $Name, '--hostname', $Name, '--restart', 'unless-stopped',
        '--privileged', '--cgroupns=private', '--tmpfs', '/run', '--tmpfs', '/run/lock', '-v', "${Name}:/state")
    $hm = Get-OwHostMachine
    if ($hm -match '^[0-9a-f]{64}$') { $runArgs += @('-e', "OPENWISES_HOST_MACHINE=$hm") }
    if (Set-OwnerKey) { $runArgs += @('-v', "${OwnerKey}:/run/openwises-host/owner-api.key:ro", '-p', '127.0.0.1:18768:8768') }
    if ($InstallCode) { $runArgs += @('-e', "OPENWISES_INSTALL_CODE=$InstallCode") }
    if ($Machine) { $runArgs += @('-e', 'OPENWISES_MACHINE=1') }
    $runArgs += "${Name}:$Version"
    $null = & $docker volume create $Name 2>$null
    $r = Invoke-Native $docker $runArgs
    return $r
}

# ---- Uninstall -------------------------------------------------------------
if ($Uninstall) {
    if (-not $isAdmin) { Fail 'admin' $adminHint[0] $adminHint[1] }
    if (-not $Yes) {
        Write-Both 'First remove this node under My nodes in your user center (it stops selling and its seats are settled), then run this again with -Yes. This deletes the node container, its data and its image from this PC.' '请先在用户中心「我的节点」中删除这个节点（停止销售并结清席位），再加 -Yes 重新运行。这会从本机删除节点容器、数据和镜像。'
        exit 4
    }
    foreach ($t in $TaskUpdate, $TaskStart) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $t -Confirm:$false; Step 'task' 'repaired' "task '$t' removed" "已删除计划任务「$t」" }
    }
    $prevAuto = (Get-Changes).dockerAutoStart
    if ($prevAuto) {
        $store = Join-Path $env:APPDATA 'Docker\settings-store.json'
        try {
            $cfg = Get-Content -Raw $store -ErrorAction Stop | ConvertFrom-Json
            if ($prevAuto -eq 'none') { $cfg.PSObject.Properties.Remove('AutoStart') } else { $cfg | Add-Member -NotePropertyName 'AutoStart' -NotePropertyValue ($prevAuto -eq 'true') -Force }
            ($cfg | ConvertTo-Json -Depth 20) | Set-Content -Encoding UTF8 $store
            Step 'docker-autostart' 'repaired' "Docker Desktop's own start-at-sign-in setting put back" '已恢复 Docker Desktop 自身的登录启动设置'
        } catch { Step 'docker-autostart' 'warn' "Docker Desktop's start-at-sign-in setting was left on; change it in Docker Desktop > Settings > General" 'Docker Desktop 的登录启动设置保持开启，可在 Docker Desktop「设置 > General」中修改' }
    }
    if (Test-Engine) {
        if ($null -ne (Get-Ctr '{{.Id}}')) { $null = & $docker rm -f $Name 2>$null; Step 'container' 'repaired' 'node container removed' '已删除节点容器' } else { Step 'container' 'skipped' 'no node container' '没有节点容器' }
        $null = & $docker volume inspect $Name 2>$null
        if ($LASTEXITCODE -eq 0) { $null = & $docker volume rm $Name 2>$null; Step 'data' 'repaired' "data volume $Name deleted" "已删除数据卷 $Name" } else { Step 'data' 'skipped' 'no data volume' '没有数据卷' }
        $imgs = @(& $docker image ls --format '{{.Repository}}:{{.Tag}}' 2>$null | Where-Object { $_ -like "${Name}:*" })
        foreach ($i in $imgs) { $null = & $docker image rm $i 2>$null }
        Step 'image' $(if ($imgs.Count) { 'repaired' } else { 'skipped' }) "$($imgs.Count) node image(s) removed" "已删除 $($imgs.Count) 个节点镜像"
        Remove-Item -Force -LiteralPath $OwnerKey -ErrorAction SilentlyContinue
    } elseif (Test-Path $docker) {
        Step 'container' 'failed' 'Docker Desktop is not running: open it, then run this again to remove the container and its data' 'Docker Desktop 未运行：请打开它后重新运行，以删除容器和数据'
    } else { Step 'container' 'skipped' 'Docker Desktop is not installed' '未安装 Docker Desktop' }
    $chg = Get-Changes
    if ($chg.dockerUsers) {
        try { Remove-LocalGroupMember -Group 'docker-users' -Member $chg.dockerUsers -ErrorAction Stop; Step 'docker-users' 'repaired' 'the Windows user OpenWises added was removed from docker-users' '已将 OpenWises 加入的 Windows 用户移出 docker-users 组' }
        catch { Step 'docker-users' 'skipped' 'docker-users membership already gone' 'docker-users 组成员已不存在' }
    }
    if ($RemoveDocker) {
        $inst = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop Installer.exe'
        if (-not $chg.dockerInstalled) { Step 'docker' 'skipped' 'Docker Desktop was not installed by OpenWises; it stays' 'Docker Desktop 不是 OpenWises 安装的，保留' }
        elseif (Test-Path $inst) {
            $p = Start-Process -FilePath $inst -ArgumentList @('uninstall', '--quiet') -Wait -PassThru
            if ($p.ExitCode -eq 0) { Step 'docker' 'repaired' 'Docker Desktop removed' '已卸载 Docker Desktop' } else { Step 'docker' 'warn' "the Docker Desktop uninstaller ended with code $($p.ExitCode); remove it under Settings > Apps" "Docker Desktop 卸载程序返回代码 $($p.ExitCode)，请在「设置 > 应用」中删除" }
        } else { Step 'docker' 'skipped' 'Docker Desktop is not installed' '未安装 Docker Desktop' }
    }
    foreach ($f in 'Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform') {
        if ($chg."feature-$f") { Step "feature-$f" 'warn' "Windows feature $f was turned on by OpenWises and stays on (other WSL / VM apps may need it). To turn it off: Disable-WindowsOptionalFeature -Online -FeatureName $f, then restart" "Windows 功能 $f 由 OpenWises 开启，保持开启（其他 WSL / 虚拟机软件可能在用）。如需关闭：Disable-WindowsOptionalFeature -Online -FeatureName $f，然后重启" }
    }
    if (Test-Path $powerFile) {
        try {
            $p = Get-Content -Raw $powerFile | ConvertFrom-Json
            $null = & powercfg.exe /change standby-timeout-ac ([int]$p.standby)
            $null = & powercfg.exe /change hibernate-timeout-ac ([int]$p.hibernate)
            Remove-Item -Force $powerFile
            Step 'power' 'repaired' ('sleep settings put back (sleep after {0} min plugged in)' -f $p.standby) ('已恢复睡眠设置（接电源 {0} 分钟后睡眠）' -f $p.standby)
        } catch { Step 'power' 'warn' 'sleep settings not put back; set them under Settings > System > Power' '睡眠设置未能恢复，请在「设置 > 系统 > 电源」中调整' }
    } else { Step 'power' 'skipped' 'sleep settings were not changed by OpenWises' '睡眠设置未被 OpenWises 改动' }
    Remove-Item -Force $selfCopy, $stateFile -ErrorAction SilentlyContinue
    Write-Both 'The node is removed from this PC. Docker Desktop stays installed unless -RemoveDocker was given (other apps may use it; you can also remove it under Settings > Apps).' '节点已从本机移除。除非加了 -RemoveDocker，Docker Desktop 保留（其他软件可能在用；也可在「设置 > 应用」中删除）。'
    exit 0
}

# ---- Daily update (the task runs the saved copy of this file) --------------
if ($Update) {
    if (-not (Test-Engine)) { Write-Host 'update: Docker is not running; next time.'; exit 0 }
    $r = Invoke-Native $docker @('exec', $Name, '/usr/local/lib/openwises/node-update/fetch-image', '--arch', $arch)
    if ($r[0] -ne 0 -or $r[1] -notmatch '^\s*\{') { Write-Host ('update: no image check (' + ($r[1] -split "`n")[-1] + ')'); exit 0 }
    $j = $r[1] | ConvertFrom-Json
    if (-not $j.version) { Write-Host 'update: up to date'; exit 0 }
    if ($j.file -ne '/state/cache/next-image.tar.gz' -or $j.image_id -notmatch '^[0-9a-f]{64}$' -or $j.version -notmatch '^\d+\.\d+\.\d+$') { Write-Host 'update: unexpected answer'; exit 1 }
    $tmp = Join-Path $env:TEMP 'openwises-next-image.tar.gz'
    $null = & $docker cp "${Name}:$($j.file)" $tmp
    $null = & $docker load -i $tmp
    Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    $got = Get-ImageId "${Name}:$($j.version)"
    if (-not $got -or -not (@($j.image_id, $j.manifest_digest) -contains $got)) { Write-Host "update: image check failed ($got); the running node is kept"; exit 1 }
    $old = Get-Ctr '{{.Config.Image}}'
    $null = & $docker rename $Name "$Name-previous"
    $null = & $docker stop "$Name-previous"
    $script:Version = $j.version
    $r = New-NodeContainer ''
    Start-Sleep -Seconds 60
    if ($r[0] -eq 0 -and (Get-Ctr '{{.State.Running}}') -eq 'true') {
        $null = & $docker rm "$Name-previous"
        Write-Host "update: $old -> ${Name}:$($j.version)"
        exit 0
    }
    $null = & $docker rm -f $Name
    $null = & $docker rename "$Name-previous" $Name
    $null = & $docker start $Name
    Write-Host "update: the new container did not start; $old kept"
    exit 1
}

# ---- What happens (shown before anything changes) --------------------------
if (-not $CheckOnly -and $Code -and $Code -notmatch '^owi_[0-9a-f]{32}$') {
    Fail 'code' 'Invalid install code. Copy the full command from your OpenWises user center again.' '安装码无效，请回到 OpenWises 用户中心重新复制完整命令。'
}
Write-Both "OpenWises node $Version for this PC. Every OpenWises node runs as a Docker container. This installs, only where missing: Windows WSL2 (may need one restart), Docker Desktop $DockerVersion (about 600 MB download, 3 GB on disk), and the OpenWises node container (about 1 GB download; it uses up to 4 GB memory and can grow to 40 GB on disk). Nothing is opened on your router or firewall. The PC no longer sleeps while plugged in, and Docker Desktop starts when you sign in to Windows." "在这台电脑上部署 OpenWises 节点 $Version。所有 OpenWises 节点都以 Docker 容器运行。只补装缺少的部分：Windows 的 WSL2（可能需要重启一次）、Docker Desktop $DockerVersion（下载约 600 MB，占用约 3 GB）、OpenWises 节点容器（下载约 1 GB，运行时最多 4 GB 内存，最多占用 40 GB 磁盘）。不需要改路由器或防火墙。接电源时电脑不再睡眠，登录 Windows 时 Docker Desktop 自动启动。"
Write-Both "Docker Desktop licence: free for personal use, education and small businesses; companies with 250 or more employees or more than USD 10 million yearly revenue need a paid Docker subscription: $LicenceUrl" "Docker Desktop 许可：个人、教育和小企业免费；员工 250 人及以上或年收入超过 1000 万美元的公司需购买 Docker 付费订阅：$LicenceUrl"
Write-Host ''
if (-not $isAdmin -and -not $CheckOnly) { Fail 'admin' $adminHint[0] $adminHint[1] }

# ---- 1. This PC ------------------------------------------------------------
$build = [Environment]::OSVersion.Version.Build
if ($build -lt 19044) {
    Fail 'os' "Windows 10 21H2 or later, or Windows 11, is needed (this PC: build $build). Run Windows Update, or use a Linux server." "需要 Windows 10 21H2 及以上或 Windows 11（当前版本号 $build）。请先运行 Windows 更新，或改用 Linux 服务器。"
} else { Step 'os' 'ok' "Windows build $build" "Windows 版本号 $build" }
if (-not $arch -or -not [Environment]::Is64BitOperatingSystem) {
    Fail 'arch' "64-bit Windows (x64 or ARM64) is needed (this PC: $env:PROCESSOR_ARCHITECTURE)." "需要 64 位 Windows（x64 或 ARM64），当前为 $env:PROCESSOR_ARCHITECTURE。"
} elseif (-not ($CtrSha[$arch] -match '^[0-9a-f]{64}$')) {
    Fail 'arch' "This release has no $arch node image." "此版本没有 $arch 节点镜像。"
} else { Step 'arch' 'ok' "64-bit ($arch)" "64 位（$arch）" }

$cs = Get-CimInstance Win32_ComputerSystem
$memGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
$cores = [int]$cs.NumberOfLogicalProcessors
if ($memGB -lt 6 -or $cores -lt 2) {
    Fail 'memory' "This PC has $memGB GB memory and $cores CPU threads; the node with Docker Desktop needs 2 CPU threads and 6 GB (8 GB or more is better)." "这台电脑内存 $memGB GB、$cores 个 CPU 线程；节点加 Docker Desktop 至少需要 2 线程和 6 GB 内存（建议 8 GB 及以上）。"
} elseif ($memGB -lt 8) {
    Step 'memory' 'warn' "$memGB GB memory, $cores CPU threads; the PC may get slow (8 GB or more is better)" "内存 $memGB GB、$cores 线程；电脑可能变慢（建议 8 GB 及以上）"
} else { Step 'memory' 'ok' "$memGB GB memory, $cores CPU threads" "内存 $memGB GB、$cores 线程" }

$drive = $env:SystemDrive
$freeGB = [math]::Floor((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive'").FreeSpace / 1GB)
$haveCtr = $false
if ((Test-Path $docker) -and (Test-Engine)) { $haveCtr = $null -ne (Get-Ctr '{{.Id}}') }
if ($haveCtr) {
    Step 'disk' 'ok' "$freeGB GB free on $drive" "$drive 剩余 $freeGB GB"
} elseif ($freeGB -lt 20) {
    Fail 'disk' "Only $freeGB GB free on $drive; free at least 20 GB (Docker Desktop and the node can grow to 45 GB)." "$drive 仅剩 $freeGB GB，请至少腾出 20 GB（Docker Desktop 和节点最多占用 45 GB）。"
} elseif ($freeGB -lt 50) {
    Step 'disk' 'warn' "$freeGB GB free on $drive; Docker Desktop and the node can grow to 45 GB" "$drive 剩余 $freeGB GB，Docker Desktop 和节点最多占用 45 GB"
} else { Step 'disk' 'ok' "$freeGB GB free on $drive" "$drive 剩余 $freeGB GB" }

if ($cs.HypervisorPresent) {
    Step 'virtualization' 'ok' 'virtualization on (hypervisor running)' '虚拟化已开启（虚拟机平台在运行）'
} elseif ((Get-CimInstance Win32_Processor | Select-Object -First 1).VirtualizationFirmwareEnabled) {
    Step 'virtualization' 'ok' 'virtualization on in the BIOS/UEFI' 'BIOS/UEFI 中虚拟化已开启'
} else {
    Fail 'virtualization' 'Virtualization is turned off. Restart, open the BIOS/UEFI settings (usually F2, F10, Del or Esc right after power-on), turn on Intel VT-x / Intel Virtualization Technology or AMD-V / SVM Mode, save, start Windows, then run the command again.' '虚拟化未开启。请重启电脑，开机时按 F2、F10、Del 或 Esc 进入 BIOS/UEFI，开启 Intel VT-x（Intel Virtualization Technology）或 AMD-V（SVM Mode），保存后进入 Windows，再重新运行命令。'
}

# Clock and network: TLS, the image checks and the node's tokens need a
# close clock; the node needs the centre and Cloudflare's tunnel (out only).
function Get-Skew { try { $r = Invoke-WebRequest -UseBasicParsing -Method Head -Uri ($Origin + '/') -TimeoutSec 10 -ErrorAction Stop; return [int]([DateTime]::Parse($r.Headers['Date']).ToUniversalTime() - [DateTime]::UtcNow).TotalSeconds } catch { return $null } }
$skew = Get-Skew
if ($null -eq $skew) {
    Fail 'network' "Cannot reach $Origin. Check the network (and any proxy), then run the command again." "无法访问 $Origin，请检查网络（及代理）后重新运行命令。"
} elseif ([math]::Abs($skew) -le 120) {
    Step 'clock' 'ok' "clock within $([math]::Abs($skew)) s" "时钟误差 $([math]::Abs($skew)) 秒"
} elseif ($CheckOnly) {
    Step 'clock' 'warn' "the clock is off by $skew s; the install will set it" "时钟偏差 $skew 秒，安装时会自动校准"
} else {
    try { Set-Service w32time -StartupType Automatic -ErrorAction Stop; Start-Service w32time -ErrorAction Stop } catch { $null = $_ }
    $null = & w32tm.exe /resync /force 2>$null
    Start-Sleep -Seconds 2
    $skew2 = Get-Skew
    if ($null -ne $skew2 -and [math]::Abs($skew2) -le 120) { Step 'clock' 'repaired' "clock was off by $skew s; synchronised" "时钟偏差 $skew 秒，已校准" }
    else { Fail 'clock' "The clock is off by $skew2 s and could not be set. Open Settings > Time & language, turn on Set time automatically, press Sync now, then run the command again." "时钟偏差 $skew2 秒且无法自动校准。请打开「设置 > 时间和语言」，开启「自动设置时间」并点「立即同步」，再重新运行命令。" }
}
$cf = $false
try {
    $tcp = New-Object Net.Sockets.TcpClient
    $ar = $tcp.BeginConnect('region1.v2.argotunnel.com', 7844, $null, $null)
    $cf = $ar.AsyncWaitHandle.WaitOne(6000) -and $tcp.Connected
    $tcp.Close()
} catch { $cf = $false }
# Local proxy software (system proxy, a local listener, a TUN adapter): the
# downloads here follow the system proxy, but the node's Cloudflare tunnel
# (port 7844) does not use an HTTP proxy: it needs a direct route or TUN.
$proxy = ''
try {
    $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    if ($ie.ProxyEnable -eq 1 -and $ie.ProxyServer) { $proxy = "system proxy $($ie.ProxyServer)" }
} catch { $null = $_ }
$localPorts = @(10808, 10809, 7890, 7891, 7897, 1080, 2080) | Where-Object { Get-NetTCPConnection -State Listen -LocalPort $_ -ErrorAction SilentlyContinue }
if (-not $proxy -and $localPorts) { $proxy = "local proxy port $($localPorts -join ', ')" }
$tun = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'Wintun|WireGuard|TAP-Windows|sing-tun|Meta|Clash|v2ray|tun' })
if ($tun.Count) { $proxy = (@($proxy, "TUN adapter $($tun[0].InterfaceDescription)") | Where-Object { $_ }) -join ', ' }
if (-not $proxy) { Step 'proxy' 'ok' 'no local proxy software found' '未发现本地代理软件' }
elseif ($tun.Count) { Step 'proxy' 'ok' "proxy software found ($proxy); TUN mode carries the node's connections" "发现代理软件（$proxy）；TUN 模式可承载节点的连接" }
else { Step 'proxy' 'warn' "proxy software found ($proxy): downloads use it, but the node's tunnel (Cloudflare, port 7844) does not use an HTTP proxy. It needs a direct route, or turn on the proxy software's TUN mode" "发现代理软件（$proxy）：下载会经过它，但节点隧道（Cloudflare，端口 7844）不走 HTTP 代理，需要能直连，或在代理软件中开启 TUN 模式" }
if ($cf) { Step 'tunnel' 'ok' 'Cloudflare tunnel reachable (outbound port 7844)' '可连接 Cloudflare 隧道（出站端口 7844）' }
else { Fail 'tunnel' "Cannot reach Cloudflare's tunnel (region1.v2.argotunnel.com, outbound port 7844). Allow outbound TCP and UDP 7844 in the firewall or proxy, then run the command again." '无法连接 Cloudflare 隧道（出站端口 7844）。请在防火墙或代理中放行出站 TCP/UDP 7844，再重新运行命令。' }

# ---- 2. WSL2 (Docker Desktop's engine runs in it) --------------------------
$restart = $false
$featuresKnown = $true
foreach ($feature in 'Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform') {
    $state = $null
    try { $state = (Get-WindowsOptionalFeature -Online -FeatureName $feature -ErrorAction Stop).State } catch { $featuresKnown = $false; break }
    if ($state -eq 'Enabled') { Step "feature-$feature" 'ok' "Windows feature $feature on" "Windows 功能 $feature 已开启"; continue }
    if ($state -eq 'EnablePending') { $restart = $true; Step "feature-$feature" 'warn' "Windows feature $feature waits for a restart" "Windows 功能 $feature 等待重启后生效"; continue }
    if ($CheckOnly) { Step "feature-$feature" 'warn' "Windows feature $feature is off; the install turns it on (one restart)" "Windows 功能 $feature 未开启，安装时会开启（需重启一次）"; continue }
    $r = Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart -WarningAction SilentlyContinue
    if ($r.RestartNeeded) { $restart = $true }
    Add-Change "feature-$feature" $true
    Step "feature-$feature" 'repaired' "Windows feature $feature turned on" "已开启 Windows 功能 $feature"
}
if (-not $featuresKnown) { Step 'features' 'skipped' 'Windows features are read as administrator (the install checks them)' 'Windows 功能需管理员身份读取（安装时会检查）' }
if ($restart -and -not $CheckOnly) {
    Write-Host ''
    Write-Both 'WSL is turned on. Restart Windows now, then run the same command again (OpenWises Desktop continues by itself after the restart).' '已开启 WSL。请现在重启 Windows，然后重新运行同一条命令（OpenWises 桌面端会在重启后自动继续）。'
    if ($Machine) { Write-Host 'OWRESTART' }
    exit 3
}
function Get-WslVersion {
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { return $null }
    $v = Invoke-Native 'wsl.exe' @('--version')
    if ($v[0] -eq 0 -and $v[1] -match '(?m)^WSL[^:：]*[:：]\s*(\d+)\.(\d+)\.(\d+)') { return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3]) }
    return $null
}
$wslVer = Get-WslVersion
if ($wslVer -and $wslVer -ge [version]'2.1.5') {
    Step 'wsl' 'ok' "WSL $wslVer" "WSL $wslVer"
} elseif ($CheckOnly) {
    Step 'wsl' 'warn' 'the WSL app is missing or too old; the install updates it' 'WSL 应用缺失或版本过旧，安装时会更新'
} else {
    $null = Invoke-Native 'wsl.exe' @('--update')
    $wslVer = Get-WslVersion
    if (-not ($wslVer -and $wslVer -ge [version]'2.1.5')) { $null = Invoke-Native 'wsl.exe' @('--update', '--web-download'); $wslVer = Get-WslVersion }
    if (-not ($wslVer -and $wslVer -ge [version]'2.1.5')) {
        $null = New-Item -ItemType Directory -Force -Path $owDir
        $msi = Join-Path $cacheDir 'wsl.msi'
        $e = Get-Verified $WslMsi[$arch].Url $WslMsi[$arch].Sha256 $msi 'O=Microsoft Corporation' 'wsl'
        if ($e) { Fail 'download' "The WSL app could not be downloaded or failed its check ($e). Run Windows Update, then run the command again." "WSL 应用下载失败或校验未通过（$e）。请运行 Windows 更新后重新运行命令。" }
        $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart') -Wait -PassThru
        Remove-Item -Force $msi
        if ($p.ExitCode -eq 3010) {
            Write-Both 'The WSL app is installed. Restart Windows now, then run the same command again.' 'WSL 应用已安装。请现在重启 Windows，然后重新运行同一条命令。'
            if ($Machine) { Write-Host 'OWRESTART' }
            exit 3
        }
        $wslVer = Get-WslVersion
    }
    if ($wslVer -and $wslVer -ge [version]'2.1.5') { Step 'wsl' 'repaired' "WSL updated to $wslVer" "WSL 已更新到 $wslVer" }
    else { Fail 'wsl' 'The WSL app could not be installed or updated. Run Windows Update, restart, then run the command again.' 'WSL 应用无法安装或更新。请运行 Windows 更新并重启后，重新运行命令。' }
}

# ---- 3. Docker Desktop -----------------------------------------------------
if (Test-Path $dockerApp) {
    $dv = (Get-Item $dockerApp).VersionInfo.ProductVersion
    Step 'docker' 'ok' "Docker Desktop $dv installed" "已安装 Docker Desktop $dv"
} elseif ($CheckOnly) {
    Step 'docker' 'warn' "Docker Desktop $DockerVersion will be installed" "将安装 Docker Desktop $DockerVersion"
} else {
    Write-Both "Downloading Docker Desktop $DockerVersion (about 600 MB) ..." "正在下载 Docker Desktop $DockerVersion（约 600 MB）…"
    $null = New-Item -ItemType Directory -Force -Path $owDir
    $exe = Join-Path $cacheDir "DockerDesktopInstaller-$DockerVersion-$arch.exe"
    $e = Get-Verified $DockerExe[$arch].Url $DockerExe[$arch].Sha256 $exe 'O=Docker Inc' 'docker'
    if ($e) { Fail 'download' "Docker Desktop could not be downloaded ($e). Nothing was installed. Run the same command again: the download continues where it stopped." "Docker Desktop 下载失败（$e），未安装任何内容。重新运行同一条命令即可从中断处继续下载。" }
    $p = Start-Process -FilePath $exe -ArgumentList @('install', '--quiet', '--accept-license', '--backend=wsl-2') -Wait -PassThru
    if ($p.ExitCode -eq 0) { Remove-Item -Force $exe -ErrorAction SilentlyContinue }
    if ($p.ExitCode -ne 0 -or -not (Test-Path $dockerApp)) { Fail 'docker' "The Docker Desktop installer ended with code $($p.ExitCode). Restart Windows and run the command again; if it fails again, contact hello@openwises.com." "Docker Desktop 安装程序返回代码 $($p.ExitCode)。请重启 Windows 后重新运行命令；仍失败请联系 hello@openwises.com。" }
    Add-Change 'dockerInstalled' $true
    Step 'docker' 'repaired' "Docker Desktop $DockerVersion installed" "已安装 Docker Desktop $DockerVersion"
}
# Docker Desktop never started for this user yet (read before the settings
# below are written): its first start shows the licence screen.
$firstRun = -not (Test-Path (Join-Path $env:LOCALAPPDATA 'Docker')) -and -not (Test-Path (Join-Path $env:APPDATA 'Docker\settings-store.json'))
if (-not $CheckOnly) {
    # docker-users: this Windows user may use Docker without administrator
    # rights (from the next sign-in).
    $member = @(Get-LocalGroupMember -Group 'docker-users' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $user }).Count -gt 0
    if (-not $member) { try { Add-LocalGroupMember -Group 'docker-users' -Member $user -ErrorAction Stop; Add-Change 'dockerUsers' $user; Step 'docker-users' 'repaired' 'this Windows user added to docker-users' '已将当前 Windows 用户加入 docker-users 组' } catch { Step 'docker-users' 'warn' 'this Windows user could not be added to docker-users' '未能将当前 Windows 用户加入 docker-users 组' } }
    else { Step 'docker-users' 'skipped' 'this Windows user is already in docker-users' '当前 Windows 用户已在 docker-users 组' }
    # Start at sign-in (Kris 2026-11-22: the default, never a manual step),
    # in two independent ways: Docker Desktop's own setting and a logon task.
    $store = Join-Path $env:APPDATA 'Docker\settings-store.json'
    $okSetting = $false
    try {
        $cfg = if (Test-Path $store) { Get-Content -Raw $store | ConvertFrom-Json } else { New-Object psobject }
        if ($cfg.PSObject.Properties['AutoStart']) { $prevAuto = "$($cfg.AutoStart)".ToLower() } else { $prevAuto = 'none' }
        $changed = $false
        foreach ($kv in @(@('AutoStart', $true), @('OpenUIOnStartupDisabled', $true), @('UseWindowsContainers', $false))) {
            if ($cfg.PSObject.Properties[$kv[0]] -and $cfg.($kv[0]) -eq $kv[1]) { continue }
            $cfg | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force; $changed = $true
        }
        if ($changed) {
            $null = New-Item -ItemType Directory -Force -Path (Split-Path $store); ($cfg | ConvertTo-Json -Depth 20) | Set-Content -Encoding UTF8 $store
            if (-not (Get-Changes).dockerAutoStart) { Add-Change 'dockerAutoStart' $prevAuto }
        }
        $okSetting = $true
    } catch { $okSetting = $false }
    $newTask = $false; $okTask = $false
    try { $newTask = Register-DockerStart; $okTask = $true } catch { $okTask = $false }
    if (-not $okSetting -and -not $okTask) {
        Step 'autostart' 'warn' 'Docker Desktop could not be set to start at sign-in; turn on Docker Desktop > Settings > General > Start Docker Desktop when you sign in' '未能设置 Docker Desktop 登录时启动；请在 Docker Desktop「设置 > General」中开启「登录时启动」'
    } elseif ($changed -or $newTask) {
        Step 'autostart' 'repaired' 'Docker Desktop now starts by itself when you sign in to Windows' '已设置登录 Windows 时 Docker Desktop 自动启动'
    } else { Step 'autostart' 'skipped' 'Docker Desktop starts by itself when you sign in to Windows' '登录 Windows 时 Docker Desktop 自动启动' }
    # Automatic sign-in cannot be turned on for the person (it stores the password).
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl -and "$($wl.AutoAdminLogon)" -eq '1') {
        Step 'autologin' 'ok' 'automatic sign-in is on: after a restart the node comes back by itself' '已开启自动登录：电脑重启后节点会自动恢复'
    } else {
        Step 'autologin' 'warn' 'after a restart the node comes back only when someone signs in. To make it automatic: press Win+R, run netplwiz, untick "Users must enter a user name and password" (not available with Windows Hello-only sign-in)' '电脑重启后要有人登录，节点才会恢复。如需自动恢复：按 Win+R 运行 netplwiz，取消勾选「要使用本计算机，用户必须输入用户名和密码」（仅用 Windows Hello 登录时不可用）'
    }
}
if (Test-EngineReady) {
    Step 'engine' 'ok' 'Docker engine running' 'Docker 引擎运行中'
} elseif ($CheckOnly) {
    Step 'engine' 'warn' 'Docker engine not running; the install starts it' 'Docker 引擎未运行，安装时会启动'
} else {
    # First start ever: Docker Desktop shows its licence screen (its window
    # opens in the signed-in user's session through the task).
    if ($firstRun) {
        Step 'docker' 'warn' 'When the Docker Desktop window appears, click Accept; you can skip sign-in' 'Docker Desktop 窗口出现时请点 Accept，可以跳过登录'
    } else { Write-Both 'Starting Docker Desktop ...' '正在启动 Docker Desktop…' }
    if (Start-DockerDesktop) { Step 'engine' 'repaired' 'Docker engine started' '已启动 Docker 引擎' }
    else {
        # Nothing used the install code yet: the same command (or Desktop's
        # 「Docker 已就绪，继续部署」) continues from here.
        Step 'docker' 'failed' 'Docker did not finish starting. Open Docker Desktop, click Accept if asked, wait until it says Engine running, then run the same command again (the install code stays valid for 1 hour)' 'Docker 没有启动完成。请打开 Docker Desktop，如有提示请点 Accept，等显示 Engine running 后重新运行同一条命令（安装码 1 小时内有效）'
        if ($Machine) { Write-Host 'OWRESUME docker' }
        exit 6
    }
}
if (Test-Engine) {
    $info = (& $docker info --format '{{.OSType}} {{.MemTotal}} {{.NCPU}}' 2>$null) -split ' '
    if ($info[0] -ne 'linux') { Fail 'engine' 'Docker Desktop is set to Windows containers. Right-click its tray icon, choose Switch to Linux containers, then run the command again.' 'Docker Desktop 处于 Windows 容器模式。请右键托盘图标选「Switch to Linux containers」，再重新运行命令。' }
    $dMem = [math]::Round([double]$info[1] / 1GB, 1)
    if ($dMem -lt 3.5) { Step 'docker-memory' 'warn' "Docker may use only $dMem GB memory; the node needs 4 GB (raise it in .wslconfig, memory=)" "Docker 可用内存仅 $dMem GB，节点需要 4 GB（可在 .wslconfig 的 memory= 中调高）" }
    else { Step 'docker-memory' 'ok' "Docker may use $dMem GB memory, $($info[2]) CPUs" "Docker 可用内存 $dMem GB、$($info[2]) 个 CPU" }
}

if ($CheckOnly) {
    Write-Host ''
    if ($script:Failed) { Write-Both 'Fix the items marked ✗, then check again.' '请先处理标 ✗ 的项目，再重新检查。'; exit 1 }
    Write-Both 'This PC can run a node.' '这台电脑可以运行节点。'
    exit 0
}

# ---- 4. The node image -----------------------------------------------------
if (-not $Code -and $null -eq (Get-Ctr '{{.Id}}')) {
    Fail 'code' 'This PC is ready, but no node is installed yet: create the install command in your user center (安装节点) and run it here.' '这台电脑已准备就绪，但还没有安装节点：请在用户中心「安装节点」生成安装命令，在这里运行。'
}
$want = @($CtrId[$arch] -split ' ')
$got = Get-ImageId "${Name}:$Version"
if ($got -and ($want -contains $got)) {
    Step 'image' 'skipped' "node image $Version already loaded" "节点镜像 $Version 已就绪"
} else {
    $file = "openwises-node-$Version-container-$arch.tar.gz"
    Write-Both "Downloading the node image $Version (about 1 GB) ..." "正在下载节点镜像 $Version（约 1 GB）…"
    $tar = Join-Path $cacheDir $file
    $e = Get-Verified "$Origin/install/$file" $CtrSha[$arch] $tar '' 'image'
    if ($e) { Fail 'download' "The node image could not be downloaded ($e). Nothing was started. Run the same command again: the download continues where it stopped." "节点镜像下载失败（$e），未启动任何内容。重新运行同一条命令即可从中断处继续下载。" }
    # once more after 15 s: right after Docker's first start a load can fail
    $r = Invoke-Native $docker @('load', '-i', $tar)
    if ($r[0] -ne 0) { Start-Sleep -Seconds 15; $null = Test-EngineReady; $r = Invoke-Native $docker @('load', '-i', $tar) }
    if ($r[0] -ne 0) { Fail 'load' ('The node image could not be loaded into Docker: ' + (Get-Scrubbed $r[1])) ('节点镜像无法载入 Docker：' + (Get-Scrubbed $r[1])) }
    $got = Get-ImageId "${Name}:$Version"
    if (-not ($want -contains $got)) { Fail 'load' "The node image failed its check (image id $got). Nothing was started." '节点镜像校验未通过（镜像 ID），未启动任何内容。' }
    Remove-Item -Force $tar -ErrorAction SilentlyContinue
    Step 'image' 'repaired' "node image $Version loaded (sha256 and id checked)" "已载入节点镜像 $Version（已校验 sha256 和镜像 ID）"
}

# ---- 5. The container ------------------------------------------------------
$cur = Get-Ctr '{{.Image}}'
$curId = if ($cur) { $cur -replace '^sha256:', '' } else { '' }
if ($null -ne $cur -and $curId -eq $got) {
    if ((Get-Ctr '{{.State.Running}}') -ne 'true') { $null = & $docker start $Name; Step 'container' 'repaired' 'node container started' '已启动节点容器' }
    else { Step 'container' 'skipped' 'node container already running' '节点容器已在运行' }
    if ($Code) { Step 'code' 'warn' 'the node is already installed; the new install code was not needed' '节点已安装，新的安装码未被使用' }
} else {
    if ($null -ne $cur) { $null = & $docker rm -f $Name }
    $r = New-NodeContainer $Code
    if ($r[0] -ne 0) { $null = & $docker rm -f $Name 2>$null; Start-Sleep -Seconds 15; $null = Test-EngineReady; $r = New-NodeContainer $Code }
    if ($r[0] -ne 0) { Fail 'container' ('The node container did not start: ' + (Get-Scrubbed $r[1])) ('节点容器未能启动：' + (Get-Scrubbed $r[1])) }
    Step 'container' 'repaired' "node container started (data volume $Name, restarts by itself)" "已启动节点容器（数据卷 $Name，会自动重启）"
}

# ---- 6. No sleep while plugged in; daily update ----------------------------
function Get-AcMinutes([string]$Alias) {
    # The last two values are AC then DC (labels are translated, so read
    # them by position).
    $vals = @(& powercfg.exe /query SCHEME_CURRENT SUB_SLEEP $Alias | ForEach-Object { if ($_ -match ':\s*0x([0-9a-fA-F]+)\s*$') { $Matches[1] } })
    if ($vals.Count -ge 2) { return [int]([Convert]::ToInt64($vals[$vals.Count - 2], 16) / 60) }
    return $null
}
$standby = Get-AcMinutes 'STANDBYIDLE'
$hibernate = Get-AcMinutes 'HIBERNATEIDLE'
if (-not $AllowPower) {
    Step 'power' 'warn' 'power settings not changed: with your consent in the app (or -AllowPower) the PC no longer sleeps or hibernates while plugged in, so buyers are not cut off' '未修改电源设置：在桌面端勾选同意（或加 -AllowPower）后，接电源时电脑不再睡眠或休眠，买家不会被中断'
} elseif ($standby -eq 0 -and ($hibernate -eq 0 -or $null -eq $hibernate)) {
    Step 'power' 'skipped' 'the PC already stays awake while plugged in' '接电源时电脑已不会睡眠'
} else {
    $null = New-Item -ItemType Directory -Force -Path $owDir
    if (-not (Test-Path $powerFile)) { @{ standby = [int]$standby; hibernate = [int]$hibernate } | ConvertTo-Json | Set-Content -Encoding UTF8 $powerFile }
    $null = & powercfg.exe /change standby-timeout-ac 0
    $null = & powercfg.exe /change hibernate-timeout-ac 0
    Step 'power' 'repaired' 'the PC no longer sleeps or hibernates while plugged in (the screen may still turn off; uninstall puts it back)' '接电源时电脑不再睡眠或休眠（屏幕仍可关闭；卸载时恢复原设置）'
}
try {
    $null = New-Item -ItemType Directory -Force -Path $owDir
    Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination $selfCopy -Force -ErrorAction Stop
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -Update' -f $selfCopy)
    $t = New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.AddHours(3).AddMinutes((Get-Random -Maximum 120)))
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $had = [bool](Get-ScheduledTask -TaskName $TaskUpdate -ErrorAction SilentlyContinue)
    $null = Register-ScheduledTask -TaskName $TaskUpdate -Action $a -Trigger $t -Settings $s -Principal $p -Force -ErrorAction Stop
    Step 'updates' $(if ($had) { 'skipped' } else { 'repaired' }) 'daily check for a newer node image (03:00-05:00; only signed images are used)' '每天检查更新的节点镜像（03:00–05:00，只使用签名镜像）'
} catch { Step 'updates' 'warn' 'the daily update check could not be set up; run this command again to update' '未能设置每日更新检查；重新运行本命令即可更新' }

# ---- 7. node.sh inside the container (its own checks and the link) --------
Write-Host ''
Write-Both 'Installing the node inside the container (node.sh; its own checks follow) ...' '正在容器内安装节点（node.sh，以下是它自己的检查）…'
$shown = 0; $rc = 1; $linked = $false; $done = ''; $finished = $false; $pend = ''
$deadline = (Get-Date).AddMinutes(40)
while ((Get-Date) -lt $deadline) {
    $lines = @(& $docker exec $Name journalctl -b -u openwises-node-setup.service -o cat --no-pager 2>$null)
    if ($lines.Count -gt $shown) {
        foreach ($l in $lines[$shown..($lines.Count - 1)]) {
            # sudo / pam / package-tool noise from inside the container
            if ($l -match ' : PWD=.* ; USER=|^pam_unix\(|^debconf: |^sudo: ') { continue }
            # node.sh's human check rows: its OWCHECK lines carry them
            if ($Machine -and $l -match '^\[(✓|已修复|跳过|提示|✗|修复)') { continue }
            $isLink = $l -match '^\s{4}(https://\S+)$'
            if ($isLink -and $Machine) { if (-not $linked) { Write-Host "OWLINK $($Matches[1])"; $linked = $true } }
            elseif ($l -match '^OWLINK ') { if ($Machine -and -not $linked) { Write-Host $l; $linked = $true } }
            elseif ($l -match '^OW(CHECK|DONE|SAY) ') { Write-Host $l }
            elseif ($Machine -and $l -notmatch ' / ') {
                # node.sh prints some messages as an English line followed by
                # a Chinese line: one OWSAY; a Chinese line alone is dropped
                if ($l -match '^[\x20-\x7E]*$') { if ($pend) { Write-Host $pend }; $pend = $l }
                elseif ($pend) { Write-Host "OWSAY $l`t$pend"; $pend = '' }
            }
            else { if ($pend) { Write-Host $pend; $pend = '' }; Write-Line $l }
            if ($l -match '^OWDONE (connected|pending|failed)') { $done = $Matches[1] }
        }
        if ($pend) { Write-Host $pend; $pend = '' }
        $shown = $lines.Count
    }
    # node.sh 1.0.13+ ends with OWDONE; older images: the unit state below
    if ($done) { $rc = $(if ($done -eq 'connected') { 0 } else { 1 }); $finished = $true; break }
    # images before 1.0.14 print no OWDONE: node.sh's own last lines
    if ($lines -match '^Connected\. Your node appears|The node is already connected') { $rc = 0; $finished = $true; break }
    if ($lines -match '^Not confirmed in time|could not start its confirmation') { $finished = $true; break }
    $st = "$(& $docker exec $Name systemctl show -p ActiveState --value openwises-node-setup.service 2>$null)".Trim()
    $sub = "$(& $docker exec $Name systemctl show -p SubState --value openwises-node-setup.service 2>$null)".Trim()
    if ($st -eq 'active' -or ($st -eq 'inactive' -and $sub -eq 'dead' -and $shown -gt 0)) { $rc = 0; $finished = $true; break }
    if ($st -eq 'failed') { $finished = $true; break }
    if ((Get-Ctr '{{.State.Running}}') -ne 'true') {
        Write-Host ((& $docker logs --tail 20 $Name 2>&1) -join "`n")
        Fail 'container' 'The node container stopped. Docker Desktop must run Linux containers with the WSL2 engine; open it, then run the command again.' '节点容器已停止。Docker Desktop 必须以 WSL2 引擎运行 Linux 容器；请打开它后重新运行命令。'
    }
    Start-Sleep -Seconds 2
}
if (-not $finished) {
    Step 'setup' 'warn' 'the node setup is still running inside the container after 40 minutes; it goes on by itself: check My nodes later, or run the same command again' '容器内的节点安装 40 分钟后仍在进行，会自己继续：稍后查看「我的节点」，或重新运行同一条命令'
} elseif ($rc -ne 0) {
    $tail = Get-Scrubbed ((@($lines | Where-Object { $_ -notmatch '^OWCHECK' }) | Select-Object -Last 2) -join ' ')
    Step 'setup' 'failed' "the node setup inside the container did not finish: $tail" "容器内的节点安装未完成：$tail"
}
# The node's number and id for OpenWises Desktop (images with
# openwises-node-status, 1.0.14+): OWNODE <node_no> <node_id>
if ($Machine -and $rc -eq 0) {
    $ns = "$(@(& $docker exec $Name openwises-node-status --json 2>$null) | Select-Object -Last 1)"
    if ($ns -match '"node_id"\s*:\s*"([A-Za-z0-9-]{1,64})"') {
        $nid = $Matches[1]; $nno = 0
        if ($ns -match '"node_no"\s*:\s*([0-9]+)') { $nno = $Matches[1] }
        Write-Host "OWNODE $nno $nid"
    }
    $null = & $docker port $Name 8768/tcp 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Host "OWOWNER port=18768" }
}
if ($Machine) { Write-Host "OWEXIT $rc" }

Write-Host ''
Write-Both "Container: $Name · data volume: $Name · logs: docker logs $Name" "容器：$Name · 数据卷：$Name · 日志：docker logs $Name"
Write-Both 'Docker Desktop runs only while you are signed in to Windows: after a restart, sign in (or turn on automatic sign-in) and the node starts by itself.' 'Docker Desktop 只在登录 Windows 后运行：电脑重启后请登录（或开启自动登录），节点会自动启动。'
if (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) {
    Write-Both 'This is a laptop: closing the lid or running on battery may put it to sleep, and buyers cannot use the node then.' '这是笔记本：合盖或用电池时可能睡眠，此时买家无法使用节点。'
}
Write-Both 'Keep this PC on, plugged in and online: buyers cannot use the node while it sleeps or is off. For long-term seat sales an always-on Linux server is better.' '请让这台电脑保持开机、接通电源并联网：电脑睡眠或关机时买家无法使用节点。长期卖席位建议用一直开机的 Linux 服务器。'
exit $rc
