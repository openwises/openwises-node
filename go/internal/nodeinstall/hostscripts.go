package nodeinstall

// Windows PCs and Macs (owner 2026-11-13: sharers with only Windows or
// macOS can run a node). The centre serves two small host installers
// next to node.sh; each puts Ubuntu on the computer and runs the same
// node.sh inside it with the same single-use install code:
//
//   - node-windows.ps1: WSL2 + Ubuntu 24.04 (pinned WSL image, sha256
//     checked), systemd on, a logon task that keeps it running, no sleep
//     while plugged in.
//   - node-mac.sh: Multipass (pinned, sha256 + Developer ID signature
//     checked) and an Ubuntu 24.04 VM (2 vCPU, 4 GB, 40 GB), a launchd
//     job that keeps it running, no sleep on the power adapter.
//
// The scripts are embedded in the centre (not the node release), with
// @ORIGIN@ filled in at serve time. The user center's command checks the
// script's sha256 and passes node.sh's sha256 on, so the chain stays
// centre page (https) -> host script hash -> node.sh hash -> bundle hash.
// Both are served only while node.sh is (InstallerSHA256 != "").

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"regexp"
)

// Host script names under AssetPrefix.
const (
	WindowsScriptName = "node-windows.ps1"
	MacScriptName     = "node-mac.sh"
	// Docker Desktop host installers (container edition, 2026-11-21).
	// Served under their own names and listed only by the Desktop
	// nodes:install endpoints for accounts with the node_host feature
	// (pilot); the public install page keeps the scripts above until the
	// node 1.0.14 release switches everyone.
	DockerWindowsScriptName = "node-windows-docker.ps1"
	DockerMacScriptName     = "node-mac-docker.sh"
)

// Platforms of CommandFor.
const (
	PlatformLinux   = "linux"
	PlatformWindows = "windows"
	PlatformMac     = "mac"
)

// Platforms lists the platforms in display order.
var Platforms = []string{PlatformLinux, PlatformWindows, PlatformMac}

//go:embed hostscripts/node-windows.ps1
var windowsScript []byte

//go:embed hostscripts/node-mac.sh
var macScript []byte

//go:embed hostscripts/node-windows-docker.ps1
var dockerWindowsScript []byte

//go:embed hostscripts/node-mac-docker.sh
var dockerMacScript []byte

var originRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?$`)

// HostScript returns the served host installer name (nil when not
// served: unknown name, node.sh not released, or an unusable origin).
func (s *Service) HostScript(name string) []byte {
	if s == nil || !originRe.MatchString(s.Origin) || s.InstallerSHA256() == "" {
		return nil
	}
	var src []byte
	switch name {
	case StartUnixName, StartWindowsName:
		return s.startScript(name)
	case WindowsScriptName:
		src = windowsScript
	case MacScriptName:
		src = macScript
	case DockerWindowsScriptName:
		return s.fill(dockerWindowsScript, false)
	case DockerMacScriptName:
		return s.fill(dockerMacScript, false)
	default:
		return nil
	}
	return bytes.ReplaceAll(src, []byte("@ORIGIN@"), []byte(s.Origin))
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CommandFor is the one copy-paste install command for platform with
// code ("" when not available or code is invalid).
func (s *Service) CommandFor(platform, code string) string {
	if !codeRe.MatchString(code) {
		return ""
	}
	return s.command(platform, code)
}

// CommandTemplateFor is CommandFor with placeholder in place of the
// install code.
func (s *Service) CommandTemplateFor(platform, placeholder string) string {
	return s.command(platform, placeholder)
}

// Commands returns the command of every platform for code (all share
// the one single-use code; whichever runs first uses it).
func (s *Service) Commands(code string) map[string]string {
	out := map[string]string{}
	for _, pl := range Platforms {
		if c := s.CommandFor(pl, code); c != "" {
			out[pl] = c
		}
	}
	return out
}

func (s *Service) command(platform, arg string) string {
	sum := s.InstallerSHA256()
	if sum == "" {
		return ""
	}
	base := s.Origin + AssetPrefix
	switch platform {
	case PlatformLinux:
		return "curl -fsSLo ow-node.sh " + base + InstallerName +
			` && echo "` + sum + `  ow-node.sh" | sha256sum -c - && sudo bash ow-node.sh ` + arg
	case PlatformWindows:
		b := s.HostScript(WindowsScriptName)
		if b == nil {
			return ""
		}
		// PowerShell as administrator (Windows PowerShell 5.1 or 7).
		return `[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\ow-node-windows.ps1"; ` +
			`Invoke-WebRequest -UseBasicParsing ` + base + WindowsScriptName + ` -OutFile $f; ` +
			`if ((Get-FileHash $f -Algorithm SHA256).Hash -eq '` + hexSHA256(b) + `') { ` +
			`powershell -NoProfile -ExecutionPolicy Bypass -File $f -Code ` + arg + ` -InstallerSha256 ` + sum +
			` } else { Write-Host 'OpenWises: download check failed (sha256). / 下载校验失败。' }`
	case PlatformMac:
		b := s.HostScript(MacScriptName)
		if b == nil {
			return ""
		}
		return "curl -fsSLo ow-node-mac.sh " + base + MacScriptName +
			` && echo "` + hexSHA256(b) + `  ow-node-mac.sh" | shasum -a 256 -c - && bash ow-node-mac.sh ` + arg + " " + sum
	}
	return ""
}

// HostScriptSHA256 is the sha256 of a served host script ("" when not served).
func (s *Service) HostScriptSHA256(name string) string {
	if b := s.HostScript(name); b != nil {
		return hexSHA256(b)
	}
	return ""
}
