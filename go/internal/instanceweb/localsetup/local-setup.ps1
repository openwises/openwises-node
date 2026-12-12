# OpenWises local setup (Windows PowerShell).
# Usage: & ([scriptblock]::Create((irm '<site>/local-setup.ps1'))) <ssh-user> <ssh-host> [port]
# Writes the SSH connection to your cloud workspace into ~\.ssh\config
# (Host openwises; a re-run replaces the block, a backup is kept in
# ~\.ssh\config.openwises-bak). If VS Code's `code` command exists, also
# installs OpenWises Sync (folder sync) and points it at that host.
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$SshUser,
  [Parameter(Mandatory = $true, Position = 1)][string]$SshHost,
  [Parameter(Position = 2)][int]$SshPort = 22
)
$ErrorActionPreference = 'Stop'
$Alias = 'openwises'
$PkgUrl = '@PKG_URL@'
$PkgSha256 = '@PKG_SHA256@'
if ($SshUser -notmatch '^[a-z0-9_-]+$' -or $SshHost -notmatch '^[A-Za-z0-9.:-]+$' -or $SshPort -lt 1 -or $SshPort -gt 65535) {
  throw 'usage: <ssh-user> <ssh-host> [port]'
}

$sshDir = Join-Path $HOME '.ssh'
New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
$cfg = Join-Path $sshDir 'config'
$begin = '# >>> openwises >>>'
$end = '# <<< openwises <<<'
$old = @()
if (Test-Path -LiteralPath $cfg) {
  $old = @(Get-Content -LiteralPath $cfg)
  Copy-Item -LiteralPath $cfg -Destination "$cfg.openwises-bak" -Force
}
$keep = New-Object System.Collections.Generic.List[string]
$skip = $false; $drop = $false
foreach ($l in $old) {
  if ($l -eq $begin) { $skip = $true; continue }
  if ($l -eq $end) { $skip = $false; $drop = $true; continue }
  if ($skip) { continue }
  if ($drop -and $l -eq '') { $drop = $false; continue }
  $drop = $false
  $keep.Add($l)
}
$block = @($begin, "Host $Alias", "    HostName $SshHost", "    User $SshUser", "    Port $SshPort",
  '    IdentityFile ~/.ssh/id_gateway', $end, '')
[System.IO.File]::WriteAllLines($cfg, [string[]]($block + $keep.ToArray()), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "SSH: ssh $Alias"

# Folder sync: only when VS Code's command line is available.
$code = $null
$cmd = Get-Command code -ErrorAction SilentlyContinue
if ($cmd) { $code = $cmd.Source }
if (-not $code -and $env:LOCALAPPDATA) {
  $p = Join-Path $env:LOCALAPPDATA 'Programs\Microsoft VS Code\bin\code.cmd'
  if (Test-Path -LiteralPath $p) { $code = $p }
}
if (-not $code) { return }
try {
  $pkg = Join-Path ([System.IO.Path]::GetTempPath()) ('openwises-sync-' + [guid]::NewGuid().ToString('N') + '.vsix')
  Invoke-WebRequest -UseBasicParsing -Uri $PkgUrl -OutFile $pkg
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $pkg).Hash.ToLowerInvariant() -eq $PkgSha256) {
    & $code --install-extension $pkg --force *> $null
    if ($LASTEXITCODE -eq 0) {
      $settings = Join-Path $env:APPDATA 'Code\User\settings.json'
      New-Item -ItemType Directory -Force -Path (Split-Path $settings) | Out-Null
      $enc = New-Object System.Text.UTF8Encoding($false)
      if (-not (Test-Path -LiteralPath $settings) -or (Get-Item -LiteralPath $settings).Length -eq 0) {
        [System.IO.File]::WriteAllText($settings, "{`n    `"openwisesSync.sshHost`": `"$Alias`"`n}`n", $enc)
      } else {
        $text = [System.IO.File]::ReadAllText($settings)
        if ($text.Trim() -match '^\{\s*\}$') {
          Copy-Item -LiteralPath $settings -Destination "$settings.openwises-bak" -Force
          [System.IO.File]::WriteAllText($settings, "{`n    `"openwisesSync.sshHost`": `"$Alias`"`n}`n", $enc)
        } elseif ($text -notmatch '"openwisesSync\.sshHost"') {
          Copy-Item -LiteralPath $settings -Destination "$settings.openwises-bak" -Force
          $i = $text.IndexOf('{')
          if ($i -ge 0) {
            $text = $text.Substring(0, $i + 1) + "`n    `"openwisesSync.sshHost`": `"$Alias`"," + $text.Substring($i + 1)
            [System.IO.File]::WriteAllText($settings, $text, $enc)
          }
        }
      }
      Write-Output 'OpenWises Sync: OK'
    }
  }
} catch {
} finally {
  if ($pkg) { Remove-Item -LiteralPath $pkg -Force -ErrorAction SilentlyContinue }
}
