package nodeinstall

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// The Docker host installers are served under their own names with the
// release values; the public names keep serving today's scripts.
func TestDockerHostScriptsBesidePublicOnes(t *testing.T) {
	s := &Service{Origin: "https://openwises.com", ReleaseDir: t.TempDir()}
	os.WriteFile(filepath.Join(s.ReleaseDir, "node.sh"), []byte("#!/bin/sh\n"), 0o644)
	if s.HostScript(DockerWindowsScriptName) != nil {
		t.Fatal("docker script served without latest.json")
	}
	tsum, id, man := strings.Repeat("c", 64), strings.Repeat("a", 64), strings.Repeat("b", 64)
	os.WriteFile(filepath.Join(s.ReleaseDir, "latest.json"), []byte(`{"version":"1.0.14","bundles":{"amd64":{}},"container":{"amd64":{"file":"openwises-node-1.0.14-container-amd64.tar.gz","sha256":"`+
		tsum+`","image_id":"`+id+`","manifest_digest":"`+man+`"}}}`), 0o644)
	os.WriteFile(filepath.Join(s.ReleaseDir, "openwises-node-1.0.14-container-amd64.tar.gz"), []byte("x"), 0o644)
	win, mac := s.HostScript(DockerWindowsScriptName), s.HostScript(DockerMacScriptName)
	if win == nil || mac == nil || s.HostScriptSHA256(DockerWindowsScriptName) == "" {
		t.Fatal("docker scripts not served")
	}
	for _, b := range [][]byte{win, mac} {
		if placeholderRe.Match(b) || !bytes.Contains(b, []byte("1.0.14")) || !bytes.Contains(b, []byte(tsum)) || !bytes.Contains(b, []byte("--restart")) || bytes.Contains(b, []byte(legacybrand.Word)) {
			t.Fatal("docker script not filled in")
		}
	}
	if pub := s.HostScript(WindowsScriptName); pub == nil || bytes.Equal(pub, win) || bytes.Contains(pub, []byte("--restart unless")) && !bytes.Contains(pub, []byte("wsl")) {
		t.Fatal("public Windows script changed")
	}
	if pub := s.HostScript(MacScriptName); pub == nil || bytes.Equal(pub, mac) {
		t.Fatal("public Mac script changed")
	}
}
