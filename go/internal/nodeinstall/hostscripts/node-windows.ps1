#Requires -Version 5.1
# OpenWises node on a Windows PC: Ubuntu 24.04 in WSL2 that runs the
# normal Linux node installer. The user center (「安装节点」 ->
# 「Windows 电脑」) shows one PowerShell line (run as administrator) that
# downloads this file, checks its sha256 and runs it with the install
# code and the sha256 of node.sh:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File ow-node-windows.ps1 -Code owi_<32 hex> -InstallerSha256 <node.sh sha256> [-Yes]
#
# It never prompts. Exit codes: 0 done, 1 failed, 3 Windows restart
# needed (run the same command again after the restart).
#
# Steps: check Windows 10 21H2+ / 11, 64-bit, virtualization; turn on
# WSL2 (asks for a restart when Windows needs one, then the same command
# is run again); import the Ubuntu 24.04 WSL image (pinned, sha256
# checked) as the WSL distribution "OpenWises" for this Windows user;
# turn on systemd in it (/etc/wsl.conf); run node.sh inside it; keep it
# running (a scheduled task at logon, restarted every 5 minutes); stop
# the PC from sleeping while it is plugged in. Saved as UTF-8 with BOM
# so Windows PowerShell 5.1 reads the Chinese text.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console installer: plain text for the person at the screen.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Yes', Justification = 'Accepted for callers; the script never prompts.')]
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Code,
    [Parameter(Mandatory = $true)][string]$InstallerSha256,
    # Accepted for callers that pass it to every installer; this script
    # asks nothing itself.
    [Alias('y')][switch]$Yes
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Origin = '@ORIGIN@'
$Distro = 'OpenWises'
$TaskName = 'OpenWises node'
$Images = @{
    'AMD64' = @{
        Url    = 'https://cloud-images.ubuntu.com/wsl/releases/noble/20240423/ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz'
        Sha256 = '2a790896740b14d637dbdc583cce1ba081ac53b9e9cdb46dc09a2f73abbd9934'
    }
    'ARM64' = @{
        Url    = 'https://cloud-images.ubuntu.com/wsl/releases/noble/20240423/ubuntu-noble-wsl-arm64-24.04lts.rootfs.tar.gz'
        Sha256 = 'e113b8c49af3ab49b992b8e29550fc921e689f211abc338176f8243786173a32'
    }
}

function Write-Both([string]$En, [string]$Zh) {
    Write-Host $En
    Write-Host $Zh
}

function Exit-Install([string]$En, [string]$Zh, [int]$ExitCode = 1) {
    Write-Host ('OpenWises: ' + $En) -ForegroundColor Red
    Write-Host ('OpenWises: ' + $Zh) -ForegroundColor Red
    exit $ExitCode
}

# wsl.exe prints UTF-16 unless WSL_UTF8 is set.
$env:WSL_UTF8 = '1'
function Invoke-Wsl {
    $out = & wsl.exe @args 2>&1 | ForEach-Object { "$_" -replace "`0", '' }
    return , @($LASTEXITCODE, ($out -join "`n"))
}

if ($Code -notmatch '^owi_[0-9a-f]{32}$') {
    Exit-Install 'Missing or invalid install code. Copy the full command from your OpenWises user center again.' '安装码缺失或无效，请回到 OpenWises 用户中心重新复制完整命令。'
}
if ($InstallerSha256 -notmatch '^[0-9a-f]{64}$') {
    Exit-Install 'The command is incomplete. Copy the full command from your user center again.' '命令不完整，请回到用户中心重新复制完整命令。'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Exit-Install 'Run PowerShell as administrator: right-click Start, choose Terminal (Admin) or Windows PowerShell (Admin), then paste the command again.' '请以管理员身份运行 PowerShell：右键「开始」，选「终端(管理员)」或「Windows PowerShell(管理员)」，再粘贴命令。'
}

# 1. Windows version, CPU, memory, virtualization.
$build = [Environment]::OSVersion.Version.Build
if ($build -lt 19044) {
    Exit-Install "Windows 10 21H2 or later, or Windows 11, is needed (this PC: build $build). Run Windows Update, or use a Linux server." "需要 Windows 10 21H2 及以上或 Windows 11（当前版本号 $build）。请先运行 Windows 更新，或改用 Linux 服务器。"
}
$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
if (-not $Images.ContainsKey($arch)) {
    Exit-Install "64-bit Windows (x64 or ARM64) is needed (this PC: $arch)." "需要 64 位 Windows（x64 或 ARM64），当前为 $arch。"
}
$cs = Get-CimInstance Win32_ComputerSystem
$memGB = [math]::Floor($cs.TotalPhysicalMemory / 1GB)
if ($memGB -lt 8) {
    Write-Both "Note: this PC has $memGB GB memory; the node needs 4 GB, so the PC may get slow." "提示：这台电脑内存 $memGB GB，节点需要 4 GB，电脑可能变慢。"
}
if (-not $cs.HypervisorPresent) {
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    if (-not $cpu.VirtualizationFirmwareEnabled) {
        Exit-Install 'Virtualization is turned off. Turn on Intel VT-x / AMD-V (SVM) in the BIOS/UEFI settings, start Windows, then run the command again.' '虚拟化未开启。请在 BIOS/UEFI 设置中开启 Intel VT-x / AMD-V（SVM），进入 Windows 后重新运行命令。'
    }
}

# 2. WSL2 (Windows features first; they may need a restart).
$restart = $false
foreach ($feature in 'Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform') {
    $state = (Get-WindowsOptionalFeature -Online -FeatureName $feature).State
    if ($state -eq 'Enabled') { continue }
    if ($state -eq 'EnablePending') { $restart = $true; continue }
    Write-Both "Turning on the Windows feature $feature ..." "正在开启 Windows 功能 $feature…"
    $r = Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart
    if ($r.RestartNeeded) { $restart = $true }
}
if ($restart) {
    Write-Host ''
    Write-Both 'WSL is turned on. Restart Windows now, then open PowerShell as administrator again and paste the same command (it works for 1 hour; after that create a new one in your user center).' '已开启 WSL。请现在重启 Windows，然后再次以管理员身份打开 PowerShell，粘贴同一条命令（1 小时内有效，超时请在用户中心重新生成）。'
    exit 3
}
Write-Both 'Updating WSL ...' '正在更新 WSL…'
$null = Invoke-Wsl --update
$v = Invoke-Wsl --version
if ($v[0] -ne 0 -or $v[1] -notmatch '(?m)^WSL[^:：]*[:：]\s*(\d+)\.(\d+)\.(\d+)') {
    Exit-Install 'The WSL app is missing or too old. Run Windows Update (or: wsl --update), restart, then run the command again.' 'WSL 应用缺失或版本过旧。请运行 Windows 更新（或 wsl --update），重启后重新运行命令。'
}
$wslVer = [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
if ($wslVer -lt [version]'2.0.0') {
    Exit-Install "WSL $wslVer is too old (2.0 or later is needed). Run: wsl --update, then run the command again." "WSL $wslVer 版本过旧（需要 2.0 及以上）。请运行 wsl --update 后重新运行命令。"
}

# 3. The Ubuntu 24.04 distribution "OpenWises" (kept on a re-run).
$owDir = Join-Path $env:LOCALAPPDATA 'OpenWises'
$null = New-Item -ItemType Directory -Force -Path $owDir
$list = Invoke-Wsl --list --quiet
$have = @($list[1] -split "`n" | ForEach-Object { $_.Trim() }) -contains $Distro
if (-not $have) {
    $img = $Images[$arch]
    $tar = Join-Path $owDir 'ubuntu-24.04-wsl.tar.gz'
    Write-Both 'Downloading Ubuntu 24.04 for WSL (about 350 MB) ...' '正在下载 Ubuntu 24.04（约 350 MB）…'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $img.Url -OutFile $tar
    } catch {
        Exit-Install 'Cannot download Ubuntu. Check the network and run the command again.' '无法下载 Ubuntu，请检查网络后重新运行命令。'
    }
    if ((Get-FileHash -Algorithm SHA256 -Path $tar).Hash -ne $img.Sha256) {
        Remove-Item -Force $tar
        Exit-Install 'Ubuntu download check failed (sha256). Nothing was installed.' 'Ubuntu 下载校验失败，未安装任何内容。'
    }
    Write-Both 'Setting up Ubuntu in WSL ...' '正在 WSL 中安装 Ubuntu…'
    $r = Invoke-Wsl --import $Distro (Join-Path $owDir 'wsl') $tar --version 2
    Remove-Item -Force $tar
    if ($r[0] -ne 0) {
        Exit-Install ('WSL could not set up Ubuntu: ' + $r[1]) ('WSL 无法安装 Ubuntu：' + $r[1])
    }
}

# 4. systemd on (/etc/wsl.conf), a stable machine id, then restart the
# distribution so systemd runs. The Linux side gets its script as a file
# with LF line ends (no quoting through wsl.exe).
$inner = @'
set -eu
case "$1" in
prepare)
  printf '[boot]\nsystemd=true\n\n[interop]\nappendWindowsPath=false\n' > /etc/wsl.conf
  [ -s /etc/machine-id ] || systemd-machine-id-setup >/dev/null 2>&1 || true
  ;;
install)
  cd /root
  export DEBIAN_FRONTEND=noninteractive
  echo "Updating Ubuntu packages ... / 正在更新 Ubuntu 软件包…"
  apt-get update -qq >/dev/null && apt-get -y -qq upgrade >/dev/null || echo "Note: the package update did not finish; the node installs anyway. / 提示：软件包更新未完成，继续安装节点。"
  command -v curl >/dev/null || apt-get install -y -qq curl ca-certificates >/dev/null
  curl -fsSL --proto '=https' --tlsv1.2 -o ow-node.sh "$2/install/node.sh"
  echo "$3  ow-node.sh" | sha256sum -c --quiet - || { echo "OpenWises: node.sh check failed (sha256). Create a new command in your user center. / node.sh 校验失败，请在用户中心重新生成命令。" >&2; exit 1; }
  OPENWISES_HOST_KIND=windows-wsl bash ow-node.sh "$4"
  ;;
esac
'@
$innerFile = Join-Path $owDir 'ow-wsl.sh'
[IO.File]::WriteAllText($innerFile, ($inner -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
$p = Invoke-Wsl -d $Distro -u root -e wslpath -a $innerFile
if ($p[0] -ne 0) { Exit-Install ('WSL path error: ' + $p[1]) ('WSL 路径错误：' + $p[1]) }
$innerPath = $p[1].Trim()
$r = Invoke-Wsl -d $Distro -u root -e bash $innerPath prepare
if ($r[0] -ne 0) { Exit-Install ('Ubuntu setup failed: ' + $r[1]) ('Ubuntu 配置失败：' + $r[1]) }
$null = Invoke-Wsl --terminate $Distro
$systemd = $false
for ($i = 0; $i -lt 30; $i++) {
    if ((Invoke-Wsl -d $Distro -u root -e test -d /run/systemd/system)[0] -eq 0) { $systemd = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $systemd) {
    Exit-Install 'systemd did not start in WSL. Run: wsl --update, then wsl --shutdown, then run the command again.' 'WSL 中 systemd 未启动。请运行 wsl --update，再运行 wsl --shutdown，然后重新运行命令。'
}

# 5. Keep it running: a scheduled task at logon of this Windows user
# keeps one process open in the distribution (WSL stops an idle one);
# it is started again every 5 minutes if it ended.
$wsl = Join-Path $env:WINDIR 'System32\wsl.exe'
$conhost = Join-Path $env:WINDIR 'System32\conhost.exe'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $conhost -Argument ('--headless "{0}" -d {1} -u root -e sleep infinity' -f $wsl, $Distro)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)).Repetition
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
$taskPrincipal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$keep = $true
try {
    $null = Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $taskPrincipal -Force
    Start-ScheduledTask -TaskName $TaskName
} catch {
    $keep = $false
}

# 6. No sleep or hibernation while plugged in (the screen may still
# turn off).
$null = & powercfg.exe /change standby-timeout-ac 0
$null = & powercfg.exe /change hibernate-timeout-ac 0
Write-Both 'While plugged in, this PC no longer goes to sleep (undo: Settings > System > Power).' '接电源时这台电脑不再自动睡眠（恢复：设置 > 系统 > 电源）。'

# 7. The node installer inside WSL (output shown as it runs).
Write-Both 'Installing the node inside WSL ...' '正在 WSL 中安装节点…'
& $wsl -d $Distro -u root -e bash $innerPath install $Origin $InstallerSha256 $Code
$rc = $LASTEXITCODE

Write-Host ''
if ($keep) {
    Write-Both 'The node starts when you sign in to Windows and is restarted within 5 minutes if it stops. It does not run before you sign in.' '登录 Windows 后节点自动启动，停止后 5 分钟内自动重启；登录 Windows 之前不会运行。'
} else {
    Write-Both "Could not set up the automatic start. After a restart run: wsl -d $Distro -u root -e sleep infinity" "未能设置自动启动。电脑重启后请运行：wsl -d $Distro -u root -e sleep infinity"
}
if (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) {
    Write-Both 'This is a laptop: closing the lid or running on battery may put it to sleep, and buyers cannot use the node then.' '这是笔记本：合盖或用电池时可能睡眠，此时买家无法使用节点。'
}
Write-Both 'A Windows PC suits trials. For long-term seat sales use an always-on Linux server: when the PC sleeps or goes offline, buyers cannot use the node.' 'Windows 电脑适合试用；长期卖席位建议用一直开机的 Linux 服务器——电脑睡眠或断网时买家无法使用。'
exit $rc
