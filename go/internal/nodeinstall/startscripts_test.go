package nodeinstall

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestStartScriptsAndCommands(t *testing.T) {
	s, _, _ := newService(t)
	code := "owi_" + strings.Repeat("2", 32)
	if s.HostScript(StartUnixName) != nil || len(s.StartCommands(code)) != 0 {
		t.Fatal("start scripts served without a release")
	}
	s.ReleaseDir = t.TempDir()
	w := func(n, body string) { os.WriteFile(filepath.Join(s.ReleaseDir, n), []byte(body), 0o644) }
	w("node.sh", "#!/bin/sh\n")
	if s.HostScript(StartUnixName) != nil {
		t.Fatal("start script served without latest.json")
	}
	id, man, tsum := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	w("latest.json", `{"version":"1.0.5","installer_sha256":"x","bundles":{"amd64":{}},"container":{"amd64":{"file":"openwises-node-1.0.5-container-amd64.tar.gz","sha256":"`+
		tsum+`","image_id":"`+id+`","manifest_digest":"`+man+`"},"arm64":{"file":"openwises-node-1.0.5-container-arm64.tar.gz","sha256":"`+tsum+`","image_id":"`+id+`"}}}`)
	// the arm64 tarball is not served: its entry is left out
	w("openwises-node-1.0.5-container-amd64.tar.gz", "x")
	if s.AssetPath("openwises-node-1.0.5-container-amd64.tar.gz") == "" {
		t.Fatal("container tarball not served")
	}
	sh, ps := s.HostScript(StartUnixName), s.HostScript(StartWindowsName)
	if sh == nil || ps == nil {
		t.Fatal("start scripts not served")
	}
	node := s.InstallerSHA256()
	for _, b := range [][]byte{sh, ps} {
		if placeholderRe.Match(b) || !bytes.Contains(b, []byte(node)) || !bytes.Contains(b, []byte("1.0.5")) ||
			!bytes.Contains(b, []byte(id+" "+man)) || !bytes.Contains(b, []byte(tsum)) || bytes.Contains(b, []byte(legacybrand.Word)) {
			t.Fatal("start script not filled in")
		}
	}
	if !bytes.Contains(sh, []byte(`MAC_SHA="`+hexSHA256(s.HostScript(MacScriptName))+`"`)) ||
		!bytes.Contains(ps, []byte(`$WinSha = '`+hexSHA256(s.HostScript(WindowsScriptName))+`'`)) {
		t.Fatal("host script hashes not filled in")
	}
	if !bytes.Contains(sh, []byte(`CTR_ARM64_SHA=""`)) {
		t.Fatal("unserved arm64 image offered")
	}
	if !bytes.HasPrefix(ps, []byte("\xef\xbb\xbf")) || bytes.Contains(sh, []byte("\r")) {
		t.Fatal("start.ps1 keeps its BOM, start.sh LF only")
	}
	cmds := s.StartCommands(code)
	u := cmds[FamilyUnix]
	if !strings.HasPrefix(u, "curl -fsSLo ow-start.sh https://openwises.com/install/start.sh && ") || !strings.Contains(u, `grep -q "^`+hexSHA256(sh)+` "`) ||
		!strings.Contains(u, "then sh ow-start.sh "+code+";") {
		t.Fatalf("unix: %s", u)
	}
	win := cmds[FamilyWindows]
	if !strings.Contains(win, "https://openwises.com/install/start.ps1") || !strings.Contains(win, "'"+hexSHA256(ps)+"'") || !strings.Contains(win, "-File $f -Code "+code+" }") {
		t.Fatalf("windows: %s", win)
	}
	if s.StartCommandFor(FamilyUnix, "bad") != "" || s.StartCommandFor("bsd", code) != "" {
		t.Fatal("bad code or family")
	}
	if tm := s.StartCommandTemplateFor(FamilyUnix, "<install-code>"); !strings.Contains(tm, "sh ow-start.sh <install-code>;") {
		t.Fatalf("template: %s", tm)
	}
	// Docker command and complete removal (owner 2026-11-22).
	if c := s.ContainerCommandFor(code); !strings.Contains(c, "then sudo sh ow-start.sh --container "+code+";") || !strings.HasSuffix(c, "; rm -f ow-start.sh") {
		t.Fatalf("container: %s", c)
	}
	if c := s.ContainerRemoveCommand(); !strings.Contains(c, `grep -q "^`+hexSHA256(sh)+` "; then sudo sh ow-start.sh --remove;`) || !strings.HasSuffix(c, "; rm -f ow-start.sh") {
		t.Fatalf("remove: %s", c)
	}
	if !bytes.Contains(sh, []byte("--remove) REMOVE=1")) {
		t.Fatal("start.sh lacks --remove")
	}
	// no container section: the scripts are still served, without images
	w("latest.json", `{"version":"1.0.5","bundles":{"amd64":{}}}`)
	if b := s.HostScript(StartUnixName); b == nil || !bytes.Contains(b, []byte(`CTR_AMD64_SHA=""`)) {
		t.Fatal("start.sh without container images")
	}
	if s.ContainerCommandTemplate("x") != "" {
		t.Fatal("docker command offered without a container image")
	}
	s.Origin = "https://x'; evil"
	if s.HostScript(StartUnixName) != nil || s.StartCommandFor(FamilyWindows, code) != "" {
		t.Fatal("unsafe origin filled into a script")
	}
}
