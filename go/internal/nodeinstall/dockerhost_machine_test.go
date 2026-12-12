package nodeinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// One node per machine: the Docker host scripts pass only the machine hash
// (the Linux node.sh formula) into the container, never the raw ids.
func machineHash(mid, uuid string) string {
	h := sha256.Sum256([]byte("openwises-node-machine:" + mid + ":" + uuid))
	return hex.EncodeToString(h[:])
}

func TestDockerHostScriptsPassOnlyTheMachineHash(t *testing.T) {
	mac, err := os.ReadFile("hostscripts/node-mac-docker.sh")
	if err != nil {
		t.Fatal(err)
	}
	win, err := os.ReadFile("hostscripts/node-windows-docker.ps1")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]string{"mac": string(mac), "windows": string(win)} {
		if !strings.Contains(b, "openwises-node-machine:") || !strings.Contains(b, "OPENWISES_HOST_MACHINE=$hm") {
			t.Fatalf("%s: machine hash not passed", name)
		}
		// Only the checked 64-hex value reaches docker run.
		if strings.Count(b, "OPENWISES_HOST_MACHINE") != 1 {
			t.Fatalf("%s: OPENWISES_HOST_MACHINE used more than once", name)
		}
		for _, raw := range []string{"-e \"OPENWISES_HOST_MACHINE=$u", "IOPlatformUUID=", "MachineGuid=", "OPENWISES_HOST_MACHINE=$mid", "OPENWISES_HOST_MACHINE=$uuid"} {
			if strings.Contains(b, raw) {
				t.Fatalf("%s: raw id may reach the container (%q)", name, raw)
			}
		}
	}
	if !regexp.MustCompile(`\$hm -match '\^\[0-9a-f\]\{64\}\$'`).MatchString(string(win)) || !strings.Contains(string(mac), `[[ "$hm" =~ ^[0-9a-f]{64}$ ]]`) {
		t.Fatal("hash not checked before docker run")
	}
	if !strings.Contains(string(win), "Cryptography' -Name MachineGuid") || !strings.Contains(string(win), "Win32_ComputerSystemProduct") || strings.Count(string(win), "ToLowerInvariant()") < 2 {
		t.Fatal("windows: MachineGuid + product UUID, lowercase")
	}
}

// The Mac functions, run with a stand-in ioreg: IOPlatformUUID lowercase for both parts.
func TestMacHostMachineHashMatchesLinuxFormula(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	src, _ := os.ReadFile("hostscripts/node-mac-docker.sh")
	re := regexp.MustCompile(`(?s)host_machine_hash\(\) \{.*?\n\}\nhost_machine\(\) \{.*?\n\}\n`)
	fn := re.Find(src)
	if fn == nil {
		t.Fatal("host_machine functions not found")
	}
	dir := t.TempDir()
	ioreg := "#!/bin/sh\necho '+-o J516sAP  <class IOPlatformExpertDevice>'\necho '    \"IOPlatformSerialNumber\" = \"ABC\"'\necho '    \"IOPlatformUUID\" = \"4C4C4544-0042-3510-8051-B4C04F4A4E32\"'\n"
	os.WriteFile(filepath.Join(dir, "ioreg"), []byte(ioreg), 0o755)
	script := string(fn) + "host_machine\n"
	cmd := exec.Command(bash, "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	u := "4c4c4544-0042-3510-8051-b4c04f4a4e32"
	if got, want := strings.TrimSpace(string(out)), machineHash(u, u); got != want {
		t.Fatalf("hash %q, want %q", got, want)
	}
	// No ioreg answer: no value (the env var is left out).
	os.WriteFile(filepath.Join(dir, "ioreg"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	cmd = exec.Command(bash, "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	if out, _ := cmd.Output(); strings.TrimSpace(string(out)) != "" {
		t.Fatalf("empty ids gave %q", out)
	}
}
