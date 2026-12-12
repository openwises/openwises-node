#Requires -Version 5.1
# OpenWises node: one start command for Windows (owner 2026-11-13,
# 「也做容器版，需要加上自动检测用户的环境」). The user center shows one
# PowerShell line that downloads this file, checks its sha256 and runs it:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File ow-start.ps1 -Code owi_<32 hex> [-Yes] [-Container] [-Check]
#
# It looks at this PC, prints what it found and the way it will install,
# asks once (y/N; -Yes skips the question), then runs the installer:
#   1. WSL2 (node-windows.ps1: Ubuntu in WSL2 running node.sh); needs
#      Windows 10 21H2+ / 11, 64-bit, virtualization, administrator;
#   2. Docker Desktop (container edition) when it is installed and WSL2
#      cannot be used here, or with -Container.
# Every file it downloads is checked against the sha256 written into this
# script when the release was built. -Check only prints and changes nothing.
# Saved as UTF-8 with BOM so Windows PowerShell 5.1 reads the Chinese text.
[CmdletBinding()]
param(
    [string]$Code = '',
    [Alias('y')][switch]$Yes,
    [switch]$Container,
    [switch]$Check
)

# Continue, not Stop: Windows PowerShell 5.1 turns a native command's
# stderr (docker, wsl) into a terminating error under Stop. Failures are
# checked through exit codes and try/catch with -ErrorAction Stop.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Origin = '@ORIGIN@'
if ($env:OPENWISES_ORIGIN) { $Origin = $env:OPENWISES_ORIGIN }
$Version = '@VERSION@'
$NodeSha = '@NODE_SHA@'
$WinSha = '@WIN_SHA@'
$CtrSha = @{ 'amd64' = '@CTR_AMD64_SHA@'; 'arm64' = '@CTR_ARM64_SHA@' }
$CtrId = @{ 'amd64' = '@CTR_AMD64_ID@'; 'arm64' = '@CTR_ARM64_ID@' }
$Name = 'openwises-node'

function Write-Both([string]$En, [string]$Zh) { Write-Host $En; Write-Host $Zh }
function Stop-Start([string]$En, [string]$Zh, [int]$ExitCode = 1) {
    Write-Host ('OpenWises: ' + $En) -ForegroundColor Red
    Write-Host ('OpenWises：' + $Zh) -ForegroundColor Red
    exit $ExitCode
}

if (-not $Check) {
    if ($Code -notmatch '^owi_[0-9a-f]{32}$') {
        Stop-Start 'missing or invalid install code. Copy the full command from your OpenWises user center again.' '安装码缺失或无效，请回到 OpenWises 用户中心重新复制完整命令。'
    }
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Get-Checked([string]$File, [string]$Sha, [string]$Dest) {
    if (-not $Sha) { Stop-Start "this release has no $File." "此版本没有 $File。" }
    try { Invoke-WebRequest -UseBasicParsing -Uri "$Origin/install/$File" -OutFile $Dest -ErrorAction Stop }
    catch { Stop-Start "cannot download $File. Check the network and run the command again." "无法下载 $File，请检查网络后重新运行。" }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Dest).Hash.ToLowerInvariant() -ne $Sha) {
        Remove-Item -LiteralPath $Dest -Force -ErrorAction SilentlyContinue
        Stop-Start "download check failed for $File (sha256). Nothing was changed." "$File 校验失败，未做任何更改。"
    }
}

# ------------------------------------------------------------------ detect
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = @(Get-CimInstance Win32_Processor)
$build = [int]$os.BuildNumber
$arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { '' } }
$is64 = [Environment]::Is64BitOperatingSystem
$virtFw = [bool]($cpu | Where-Object { $_.VirtualizationFirmwareEnabled } | Select-Object -First 1)
$hyper = [bool]$cs.HypervisorPresent
$virt = $virtFw -or $hyper
$model = "$($cs.Manufacturer) $($cs.Model)"
$inVm = ''
if ($model -match 'Virtual Machine|VMware|VirtualBox|KVM|QEMU|Xen|Parallels|HVM domU|Google Compute|Amazon EC2') { $inVm = $model.Trim() }
$cores = [int]$cs.NumberOfLogicalProcessors
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
$sysDrive = $env:SystemDrive.TrimEnd(':')
$diskGb = [math]::Floor((Get-PSDrive -Name $sysDrive).Free / 1GB)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$battery = [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
$sleep = 'unknown'
try {
    $q = (powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE) -join "`n"
    if ($q -match '(?i)AC Power Setting Index:\s*0x([0-9a-f]+)') { if ([Convert]::ToInt32($Matches[1], 16) -eq 0) { $sleep = 'off' } else { $sleep = 'on' } }
} catch { }
$wsl = $false
try { $null = & wsl.exe --status 2>$null; $wsl = ($LASTEXITCODE -eq 0) } catch { }
$docker = ''
$dockerNote = ''
if (Get-Command docker -ErrorAction SilentlyContinue) {
    try { $null = & docker info 2>$null; if ($LASTEXITCODE -eq 0) { $docker = 'docker' } else { $dockerNote = 'Docker is installed but not running: open Docker Desktop' } } catch { }
} elseif (Test-Path "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe") {
    $dockerNote = 'Docker Desktop is installed but not running: open it first'
}
$netOw = $false
try { $null = Invoke-WebRequest -UseBasicParsing -Uri "$Origin/install/latest.json" -TimeoutSec 15 -ErrorAction Stop; $netOw = $true } catch { }
$netCf = $false
try {
    $tcp = New-Object Net.Sockets.TcpClient
    $ar = $tcp.BeginConnect('region1.v2.argotunnel.com', 7844, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(6000) -and $tcp.Connected) { $netCf = $true }
    $tcp.Close()
} catch { }

# ------------------------------------------------------------------ choose
$way = ''; $why = ''
$problems = New-Object System.Collections.Generic.List[string]
function Add-Problem([string]$En, [string]$Zh) { $problems.Add("  - $En`n    $Zh") }
$wslOk = $is64 -and ($build -ge 19044) -and $virt -and $WinSha
if (-not $arch) {
    Add-Problem "CPU $($env:PROCESSOR_ARCHITECTURE) is not supported (x64 or ARM64 needed)." "不支持此 CPU（需要 x64 或 ARM64）。"
} elseif ($Container) {
    $way = 'container'; $why = '-Container'
} elseif ($wslOk) {
    $way = 'wsl'; $why = 'Windows: WSL2'
} elseif ($docker) {
    $way = 'container'; $why = 'WSL2 cannot be used here: Docker Desktop / 无法使用 WSL2，改用 Docker Desktop'
} else {
    if ($build -lt 19044) { Add-Problem "Windows build $build is too old for WSL2 (Windows 10 21H2 or newer, or Windows 11)." "Windows 版本过旧（需要 Windows 10 21H2 及以上或 Windows 11）。请先更新 Windows。" }
    if (-not $virt) {
        if ($inVm) { Add-Problem "This Windows runs inside a VM ($inVm) without nested virtualization." "这台 Windows 运行在虚拟机中，且未开启嵌套虚拟化。请在宿主机开启嵌套虚拟化或在实体机上运行。" }
        else { Add-Problem "Virtualization is off. Turn on Intel VT-x / AMD-V (SVM) in the BIOS/UEFI settings, then run the same command again." "虚拟化未开启。请在 BIOS/UEFI 中开启 Intel VT-x / AMD-V (SVM)，然后重新运行同一条命令。" }
    }
    if (-not $WinSha) { Add-Problem "This release has no Windows (WSL2) installer." "此版本没有 Windows (WSL2) 安装程序。" }
    $dn = ''; if ($dockerNote) { $dn = " ($dockerNote)" }
    Add-Problem "Docker Desktop is not available either$dn. Alternatively install and open Docker Desktop (https://www.docker.com/products/docker-desktop/) and run the same command again." "也没有可用的 Docker Desktop。也可以安装并打开 Docker Desktop 后重新运行。"
}
if ($way -eq 'container' -and -not $docker) {
    Add-Problem "The container edition needs Docker Desktop, installed and running. $dockerNote" "容器版需要已安装并运行的 Docker Desktop。"
}
if ($way -eq 'container' -and $docker -and -not $CtrSha[$arch]) { Add-Problem "This release has no $arch container image." "此版本没有 $arch 容器镜像。" }
if ($way -eq 'wsl' -and -not $isAdmin) {
    Add-Problem "The WSL2 install needs an administrator PowerShell: right-click PowerShell, choose Run as administrator, and paste the same command again." "WSL2 安装需要管理员权限：右键 PowerShell，选「以管理员身份运行」，再粘贴同一条命令。"
}
if ($cores -lt 2) { Add-Problem "Only $cores CPU core(s); the node needs at least 2." "只有 $cores 个 CPU 核心，节点至少需要 2 个。" }
if ($ramGb -lt 3.7) { Add-Problem "Only $ramGb GB RAM; the node needs at least 4 GB." "内存只有 $ramGb GB，节点至少需要 4 GB。" }
if ($diskGb -lt 40) { Add-Problem "Only $diskGb GB free on ${sysDrive}:; the node needs at least 40 GB. Free up space first." "${sysDrive}: 盘只剩 $diskGb GB，节点至少需要 40 GB，请先清理空间。" }
if (-not $netOw) { Add-Problem "Cannot reach $Origin. Check the internet connection, proxy or firewall." "无法访问 $Origin，请检查网络、代理或防火墙。" }
if (-not $netCf) { Add-Problem "Cannot reach Cloudflare's tunnel (region1.v2.argotunnel.com, port 7844). Allow outbound TCP and UDP 7844 in the firewall." "无法连接 Cloudflare 隧道（端口 7844），请在防火墙放行出站 TCP/UDP 7844。" }

# ------------------------------------------------------------------ summary
function YN($b) { if ($b) { 'yes / 是' } else { 'no / 否' } }
Write-Host ''
Write-Host "OpenWises node $Version — this PC / 本机检测结果"
Write-Host "  System / 系统:            $($os.Caption) (build $build, $($env:PROCESSOR_ARCHITECTURE))"
Write-Host "  Virtual machine / 虚拟机:  $(if ($inVm) { $inVm } else { 'no / 否' })"
Write-Host "  Virtualization / 虚拟化:   $(YN $virt)    WSL: $(YN $wsl)    administrator / 管理员: $(YN $isAdmin)"
Write-Host "  Docker Desktop:           $(if ($docker) { 'running / 运行中' } elseif ($dockerNote) { $dockerNote } else { 'none / 无' })"
Write-Host "  CPU / RAM / free disk:    $cores cores · $ramGb GB · $diskGb GB (${sysDrive}:)"
Write-Host "  openwises.com:            $(YN $netOw)    Cloudflare tunnel / 隧道: $(YN $netCf)"
Write-Host "  Battery / 电池:            $(YN $battery)    sleep on AC / 接电源时睡眠: $sleep"
Write-Host ''

function Show-AlwaysOn {
    Write-Host ''
    Write-Both 'Keep this PC on, plugged in and online all the time: buyers cannot use the node while it sleeps or is off.' '请让这台电脑一直开机、接通电源并联网：电脑睡眠或关机时，使用者无法使用节点。'
}

if ($problems.Count -gt 0) {
    Write-Host 'Cannot install: / 无法安装：' -ForegroundColor Red
    $problems | ForEach-Object { Write-Host $_ }
    Write-Host ''
    exit 1
}
switch ($way) {
    'wsl' { Write-Host 'Way / 安装方式: Ubuntu in WSL2 running the Linux node (node-windows.ps1) / 在 WSL2 中的 Ubuntu 安装节点' }
    'container' {
        Write-Host "Way / 安装方式: container edition with Docker Desktop (image openwises-node:$Version, volume $Name) / 容器版"
        Write-Both '  The container runs privileged (it needs systemd, users and its own firewall rules).' '  容器以特权模式运行（需要 systemd、多用户和防火墙规则）。'
    }
}
Write-Host "  ($why)"

if ($Check) { Write-Host "CHOSEN=$way"; Show-AlwaysOn; exit 0 }
if (-not $Yes) {
    $ans = Read-Host 'Continue? / 继续吗？ [y/N]'
    if ($ans -notmatch '^(?i:y|yes)$') { Write-Host 'Nothing was changed. / 未做任何更改。'; exit 1 }
}

$tmp = Join-Path $env:TEMP ('openwises-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if ($way -eq 'wsl') {
        $f = Join-Path $tmp 'ow-node-windows.ps1'
        Get-Checked 'node-windows.ps1' $WinSha $f
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f -Code $Code -InstallerSha256 $NodeSha -Yes
        $rc = $LASTEXITCODE
        Show-AlwaysOn
        exit $rc
    }

    # container edition (Docker Desktop)
    $file = "openwises-node-$Version-container-$arch.tar.gz"
    Write-Host "Downloading the image / 正在下载镜像 ($file)…"
    $img = Join-Path $tmp $file
    Get-Checked $file $CtrSha[$arch] $img
    & docker load -i $img | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Start 'the image could not be loaded.' '镜像导入失败。' }
    Remove-Item -LiteralPath $img -Force
    $got = (& docker image inspect --format '{{.Id}}' "${Name}:$Version") -replace '^sha256:', ''
    if (-not $got -or -not ($CtrId[$arch].Split(' ') -contains $got)) { Stop-Start "image check failed (id $got). Nothing was started." '镜像校验失败，未启动任何内容。' }
    & docker container inspect $Name *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Replacing the existing container (the volume $Name keeps all data) / 替换现有容器（数据卷保留全部数据）…"
        & docker rm -f $Name | Out-Null
    }
    & docker volume create $Name | Out-Null
    $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -in 'Dhcp', 'Manual' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
    $started = $false
    foreach ($port in 2222..2231) {
        $runArgs = @('run', '-d', '--name', $Name, '--hostname', $Name, '--restart', 'unless-stopped',
            '--privileged', '--cgroupns=private', '--tmpfs', '/run', '--tmpfs', '/run/lock',
            '-v', "${Name}:/state", '-p', "${port}:22",
            '-e', "OPENWISES_INSTALL_CODE=$Code", '-e', "OPENWISES_SSH_PORT=$port")
        if ($ip) { $runArgs += @('-e', "OPENWISES_SSH_HOST=$ip") }
        $runArgs += "${Name}:$Version"
        $err = & docker @runArgs 2>&1
        if ($LASTEXITCODE -eq 0) { $started = $true; break }
        & docker rm -f $Name *> $null
        if ("$err" -notmatch 'port is already allocated|address already in use') { break }
    }
    if (-not $started) { Stop-Start "the container did not start: $err" '容器未能启动。' }
    Write-Host "Started; workspace SSH on port $port. Installing inside the container / 已启动，工作区 SSH 端口 $port；正在容器内安装…"
    $shown = 0; $rc = 1
    for ($i = 0; $i -lt 450; $i++) {
        $lines = @(& docker exec $Name journalctl -u openwises-node-setup.service -t setup -o cat --no-pager 2>$null)
        if ($lines.Count -gt $shown) {
            $lines[$shown..($lines.Count - 1)] | ForEach-Object { Write-Host $_ }
            $shown = $lines.Count
        }
        $st = (& docker exec $Name systemctl show -p ActiveState --value openwises-node-setup.service 2>$null)
        if ($st -eq 'active') { $rc = 0; break }
        if ($st -eq 'failed') { break }
        if ((& docker container inspect -f '{{.State.Running}}' $Name 2>$null) -ne 'true') {
            & docker logs --tail 30 $Name
            Stop-Start 'the container stopped. Docker Desktop must allow privileged containers with systemd (WSL2 backend).' '容器已停止；Docker Desktop 必须允许运行带 systemd 的特权容器（WSL2 后端）。'
        }
        Start-Sleep -Seconds 2
    }
    Write-Host ''
    Write-Both "Container: $Name · data volume: $Name · logs: docker logs $Name" "容器：$Name · 数据卷：$Name · 日志：docker logs $Name"
    Write-Both 'Docker Desktop must start with Windows (Settings > General > Start Docker Desktop when you sign in).' 'Docker Desktop 需要随 Windows 启动（设置 > General > 登录时启动）。'
    Show-AlwaysOn
    exit $rc
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
