package nodeinstall

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestHostScriptsAndCommands(t *testing.T) {
	s, _, _ := newService(t)
	code := "owi_" + strings.Repeat("1", 32)
	if s.HostScript(WindowsScriptName) != nil || len(s.Commands(code)) != 0 {
		t.Fatal("host scripts served without node.sh")
	}
	s.ReleaseDir = t.TempDir()
	os.WriteFile(filepath.Join(s.ReleaseDir, "node.sh"), []byte("#!/bin/sh\n"), 0o644)
	node := s.InstallerSHA256()
	win, mac := s.HostScript(WindowsScriptName), s.HostScript(MacScriptName)
	if win == nil || mac == nil || s.HostScript("node.sh") != nil || s.HostScript("../x") != nil {
		t.Fatal("host script names")
	}
	for _, b := range [][]byte{win, mac} {
		if bytes.Contains(b, []byte("@ORIGIN@")) || !bytes.Contains(b, []byte("https://openwises.com")) || bytes.Contains(b, []byte(legacybrand.Word)) {
			t.Fatal("origin not filled in")
		}
	}
	if !bytes.HasPrefix(win, []byte("\xef\xbb\xbf")) || bytes.Contains(mac, []byte("\r")) {
		t.Fatal("windows script must keep its BOM (PowerShell 5.1), mac script LF only")
	}
	cmds := s.Commands(code)
	if len(cmds) != 3 || cmds[PlatformLinux] != s.Command(code) {
		t.Fatalf("commands: %v", cmds)
	}
	w := cmds[PlatformWindows]
	if !strings.Contains(w, "https://openwises.com/install/node-windows.ps1") || !strings.Contains(w, "'"+hexSHA256(win)+"'") ||
		!strings.Contains(w, "-Code "+code+" -InstallerSha256 "+node) || !strings.Contains(w, "-ExecutionPolicy Bypass -File $f") {
		t.Fatalf("windows: %s", w)
	}
	m := cmds[PlatformMac]
	if m != "curl -fsSLo ow-node-mac.sh https://openwises.com/install/node-mac.sh && echo \""+hexSHA256(mac)+"  ow-node-mac.sh\" | shasum -a 256 -c - && bash ow-node-mac.sh "+code+" "+node {
		t.Fatalf("mac: %s", m)
	}
	if s.CommandFor(PlatformMac, "bad") != "" || s.CommandFor("bsd", code) != "" {
		t.Fatal("bad code or platform")
	}
	if tm := s.CommandTemplateFor(PlatformWindows, "<install-code>"); !strings.Contains(tm, "-Code <install-code> ") {
		t.Fatalf("template: %s", tm)
	}
	s.Origin = "https://x'; evil"
	if s.HostScript(MacScriptName) != nil || s.CommandFor(PlatformWindows, code) != "" {
		t.Fatal("unsafe origin filled into a script")
	}
}
