package nodeinstall

// One start command per OS family (owner 2026-11-13: 「也做容器版，需要加上
// 自动检测用户的环境」). start.sh (Linux and macOS) and start.ps1 (Windows)
// look at the computer, print what they found and the way they chose, ask
// once, then run node.sh (Linux with systemd), node-mac.sh (Mac VM),
// node-windows.ps1 (WSL2) or the container edition (Docker / Podman:
// Linux without systemd or apt, Docker Desktop when the VM / WSL2 cannot
// run, or --container / -Container).
//
// Like the host scripts they are embedded and filled in at serve time:
// origin, version (latest.json), the sha256 of node.sh and of the two host
// scripts as served, and per architecture the container image tarball
// sha256 and its two ids (config and manifest digest) from latest.json
// "container". So the chain is centre page (https) -> start script hash ->
// every file it runs or loads. Served only while node.sh is.

import (
	_ "embed"
	"encoding/json"
	"os"
	"regexp"
)

// Start script names under AssetPrefix, and the two families of
// StartCommandFor.
const (
	StartUnixName    = "start.sh"
	StartWindowsName = "start.ps1"
	FamilyUnix       = "unix"
	FamilyWindows    = "windows"
)

//go:embed hostscripts/start.sh
var startUnixScript []byte

//go:embed hostscripts/start.ps1
var startWindowsScript []byte

var (
	hex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	placeholderRe = regexp.MustCompile(`@[A-Z0-9_]+@`)
	containerRe   = regexp.MustCompile(`^openwises-node-[0-9]+\.[0-9]+\.[0-9]+-container-(amd64|arm64)\.tar\.gz$`)
)

// ContainerImage is one architecture of latest.json "container".
type ContainerImage struct {
	File           string `json:"file"`
	SHA256         string `json:"sha256"`
	ImageID        string `json:"image_id"`
	ManifestDigest string `json:"manifest_digest"`
}

// Containers reads latest.json "container": only complete, well-formed
// entries whose tarball is served.
func (s *Service) Containers() map[string]ContainerImage {
	out := map[string]ContainerImage{}
	p := s.AssetPath("latest.json")
	if p == "" {
		return out
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) > 1<<16 {
		return out
	}
	var doc struct {
		Container map[string]ContainerImage `json:"container"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	for _, a := range []string{"amd64", "arm64"} {
		c, ok := doc.Container[a]
		if !ok || !containerRe.MatchString(c.File) || !hex64Re.MatchString(c.SHA256) || !hex64Re.MatchString(c.ImageID) ||
			(c.ManifestDigest != "" && !hex64Re.MatchString(c.ManifestDigest)) || s.AssetPath(c.File) == "" {
			continue
		}
		out[a] = c
	}
	return out
}

func (s *Service) startScript(name string) []byte {
	var src []byte
	switch name {
	case StartUnixName:
		src = startUnixScript
	case StartWindowsName:
		src = startWindowsScript
	default:
		return nil
	}
	if s == nil || !originRe.MatchString(s.Origin) {
		return nil
	}
	return s.fill(src, true)
}

// fill puts the release values into a served script (nil while one is
// missing). withHosts adds the sha256 of the two host scripts as served.
func (s *Service) fill(src []byte, withHosts bool) []byte {
	node := s.InstallerSHA256()
	rel := s.Latest()
	if node == "" || rel == nil {
		return nil
	}
	ctr := s.Containers()
	ids := func(c ContainerImage) string {
		if c.ManifestDigest != "" {
			return c.ImageID + " " + c.ManifestDigest
		}
		return c.ImageID
	}
	vals := map[string]string{
		"@ORIGIN@": s.Origin, "@VERSION@": rel.Version, "@NODE_SHA@": node,
		"@CTR_AMD64_SHA@": ctr["amd64"].SHA256, "@CTR_AMD64_ID@": ids(ctr["amd64"]),
		"@CTR_ARM64_SHA@": ctr["arm64"].SHA256, "@CTR_ARM64_ID@": ids(ctr["arm64"]),
	}
	if withHosts {
		sumOf := func(n string) string {
			if b := s.HostScript(n); b != nil {
				return hexSHA256(b)
			}
			return ""
		}
		vals["@MAC_SHA@"] = sumOf(MacScriptName)
		vals["@WIN_SHA@"] = sumOf(WindowsScriptName)
	}
	out := placeholderRe.ReplaceAllFunc(src, func(m []byte) []byte {
		if v, ok := vals[string(m)]; ok {
			return []byte(v)
		}
		return m
	})
	if placeholderRe.Match(out) {
		return nil
	}
	return out
}

// StartCommandFor is the one start command for an OS family with code
// ("" when not available or the code is invalid).
func (s *Service) StartCommandFor(family, code string) string {
	if !codeRe.MatchString(code) {
		return ""
	}
	return s.startCommand(family, code)
}

// StartCommandTemplateFor is StartCommandFor with placeholder in place of
// the install code.
func (s *Service) StartCommandTemplateFor(family, placeholder string) string {
	return s.startCommand(family, placeholder)
}

// StartCommands returns the start command of both families for code.
func (s *Service) StartCommands(code string) map[string]string {
	out := map[string]string{}
	for _, f := range []string{FamilyUnix, FamilyWindows} {
		if c := s.StartCommandFor(f, code); c != "" {
			out[f] = c
		}
	}
	return out
}

// unixStart is the Linux / macOS start command; runner runs the checked
// script ("sh", or "sudo sh" for the Docker command so the script can
// reach the Docker daemon without a cached sudo).
func (s *Service) unixStart(runner, arg string) string {
	b := s.startScript(StartUnixName)
	if b == nil {
		return ""
	}
	// sha256sum on Linux, shasum on macOS; sh = dash, busybox or macOS sh.
	return "curl -fsSLo ow-start.sh " + s.Origin + AssetPrefix + StartUnixName + ` && if { sha256sum ow-start.sh 2>/dev/null || shasum -a 256 ow-start.sh; } | grep -q "^` +
		hexSHA256(b) + ` "; then ` + runner + ` ow-start.sh ` + arg + `; else echo "OpenWises: download check failed (sha256). / 下载校验失败。"; fi`
}

func (s *Service) startCommand(family, arg string) string {
	base := s.Origin + AssetPrefix
	switch family {
	case FamilyUnix:
		return s.unixStart("sh", arg)
	case FamilyWindows:
		b := s.startScript(StartWindowsName)
		if b == nil {
			return ""
		}
		return `[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\ow-start.ps1"; ` +
			`Invoke-WebRequest -UseBasicParsing ` + base + StartWindowsName + ` -OutFile $f; ` +
			`if ((Get-FileHash $f -Algorithm SHA256).Hash -eq '` + hexSHA256(b) + `') { ` +
			`powershell -NoProfile -ExecutionPolicy Bypass -File $f -Code ` + arg +
			` } else { Write-Host 'OpenWises: download check failed (sha256). / 下载校验失败。' }`
	}
	return ""
}

// ContainerName is the container, data volume and image repository the
// container edition uses (start.sh run_container, the Docker host scripts).
const ContainerName = "openwises-node"

// ContainerCommandFor is the Linux Docker command (owner 2026-11-22:
// 「命令也最好是 docker 部署」): start.sh with --container, so the node
// always runs as the openwises-node container whatever the distribution.
// "" while the release has no container image or code is invalid.
func (s *Service) ContainerCommandFor(code string) string {
	if !codeRe.MatchString(code) {
		return ""
	}
	return s.ContainerCommandTemplate(code)
}

// ContainerCommandTemplate is ContainerCommandFor with placeholder in
// place of the install code.
func (s *Service) ContainerCommandTemplate(placeholder string) string {
	if s == nil || len(s.Containers()) == 0 {
		return ""
	}
	c := s.unixStart("sudo sh", "--container "+placeholder)
	if c == "" {
		return ""
	}
	return c + "; rm -f ow-start.sh"
}

// ContainerRemoveCommand removes the container edition completely
// (owner 2026-11-22 「彻底清除」): start.sh --remove deletes the container,
// its data volume and every node image, asks once and prints each step;
// the downloaded script is deleted after. Docker itself stays. Without a
// served start script it is the plain Docker commands.
func (s *Service) ContainerRemoveCommand() string {
	if c := s.unixStart("sudo sh", "--remove"); c != "" {
		return c + "; rm -f ow-start.sh"
	}
	return ContainerRemoveDockerCommand()
}

// ContainerRemoveDockerCommand is the same removal as plain Docker commands.
func ContainerRemoveDockerCommand() string {
	return "sudo docker rm -f " + ContainerName + "; sudo docker volume rm " + ContainerName +
		"; sudo docker image ls -q " + ContainerName + " | xargs -r sudo docker image rm"
}
