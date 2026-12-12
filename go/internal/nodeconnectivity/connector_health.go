// connector_health.go: local health of the instance connector
// (cloudflared), used to refetch the connector envelope when the tunnel
// is down instead of waiting for a hand-written token (2026-11-11 the pilot node
// incident: the center rotated the tunnel secret, the connector kept
// the old one and logged "Invalid tunnel secret").
//
// The probe reads only local facts: the connector process started by
// this agent's unit (exact command line, same uid), the readiness
// endpoint cloudflared serves on its loopback metrics listener
// ({"readyConnections": n}), and, when the user journal is readable,
// the unit's recent "Invalid tunnel secret" lines. It never reads the
// token and never sends anything off the host.
package connectivity

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Connector health readings.
const (
	HealthReady         = "ready"          // readyConnections > 0
	HealthNotReady      = "not_ready"      // readyConnections == 0
	HealthNotRunning    = "not_running"    // no connector process for the unit
	HealthInvalidSecret = "invalid_secret" // the tunnel refused the secret
	HealthUnknown       = "unknown"        // could not tell (never acted on)
)

// ConnectorHealth is the probe NetworkReporter.CheckHealth uses.
type ConnectorHealth interface {
	Probe(ctx context.Context) string
}

// CloudflaredHealth probes the connector unit's cloudflared process.
type CloudflaredHealth struct {
	Binary    string
	TokenFile string
	// Unit is the connector unit name, for the journal signal only.
	Unit string
	// ProcRoot is "/proc" when empty (test seam).
	ProcRoot string
	Client   *http.Client
	// Journal returns recent unit log text; nil disables the signal.
	Journal func(ctx context.Context, unit string) []byte
}

// UserJournal reads the last few minutes of a user unit's journal.
// Errors (no journal access, no journalctl) yield nil: the signal is a
// hint, readiness is the primary check.
func UserJournal(ctx context.Context, unit string) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, bin := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, bin, "--user", "-u", unit, "--since", "-5min",
			"-o", "cat", "-n", "200", "--no-pager", "-q")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=" + os.Getenv("HOME"),
			"XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR")}
		out, err := cmd.Output()
		if err != nil || len(out) > 1<<20 {
			return nil
		}
		return out
	}
	return nil
}

// Probe returns one of the Health* readings.
func (h *CloudflaredHealth) Probe(ctx context.Context) string {
	root := h.ProcRoot
	if root == "" {
		root = "/proc"
	}
	pids := connectorPIDs(root, h.Binary, h.TokenFile)
	if len(pids) == 0 {
		return h.withSignal(ctx, HealthNotRunning)
	}
	reading := HealthUnknown
	for _, pid := range pids {
		for _, port := range loopbackListenPorts(root, pid) {
			n, ok := h.readyConnections(ctx, port)
			if !ok {
				continue
			}
			if n > 0 {
				return HealthReady
			}
			reading = HealthNotReady
		}
	}
	return h.withSignal(ctx, reading)
}

func (h *CloudflaredHealth) withSignal(ctx context.Context, reading string) string {
	if h.Journal != nil && h.Unit != "" && InvalidTunnelSecret(h.Journal(ctx, h.Unit)) {
		return HealthInvalidSecret
	}
	return reading
}

// InvalidTunnelSecret reports whether connector log text carries the
// tunnel's secret refusal.
func InvalidTunnelSecret(logText []byte) bool {
	return bytes.Contains(bytes.ToLower(logText), []byte("invalid tunnel secret"))
}

// connectorPIDs lists same-uid processes whose command line is exactly
// the unit's ExecStart (connectorUnitContent).
func connectorPIDs(root, binary, tokenFile string) []int {
	if binary == "" || tokenFile == "" {
		return nil
	}
	want := []string{binary, "tunnel", "--no-autoupdate", "run", "--token-file", tokenFile}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	uid := uint32(os.Getuid())
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(root, e.Name())
		st, err := os.Stat(dir)
		if err != nil {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != uid {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil || len(raw) > 65536 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if len(args) != len(want) {
			continue
		}
		match := sameConnectorBinary(args[0], binary)
		for i := 1; match && i < len(want); i++ {
			if args[i] != want[i] {
				match = false
			}
		}
		if match {
			pids = append(pids, pid)
		}
	}
	return pids
}

// loopbackListenPorts returns the TCP ports pid listens on at
// 127.0.0.1 or ::1 (its socket inodes matched against net/tcp{,6}).
func loopbackListenPorts(root string, pid int) []int {
	fdDir := filepath.Join(root, strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			inodes[link[len("socket:["):len(link)-1]] = true
		}
	}
	if len(inodes) == 0 {
		return nil
	}
	var ports []int
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(root, strconv.Itoa(pid), "net", name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			// sl local rem st tx:rx tr:when retrnsmt uid timeout inode
			if len(fields) < 10 || fields[3] != "0A" || !inodes[fields[9]] {
				continue
			}
			host, portHex, ok := strings.Cut(fields[1], ":")
			if !ok || (host != "0100007F" && host != "00000000000000000000000001000000") {
				continue
			}
			port, err := strconv.ParseUint(portHex, 16, 16)
			if err == nil && port > 0 {
				ports = append(ports, int(port))
			}
		}
		f.Close()
	}
	return ports
}

// readyConnections asks cloudflared's /ready endpoint (200 when ready,
// 503 when not; both carry readyConnections).
func (h *CloudflaredHealth) readyConnections(ctx context.Context, port int) (int64, bool) {
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/ready", port), nil)
	if err != nil {
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	return ParseReadyConnections(io.LimitReader(resp.Body, 4096))
}

// ParseReadyConnections reads cloudflared's readiness JSON.
func ParseReadyConnections(r io.Reader) (int64, bool) {
	var body struct {
		ReadyConnections *int64 `json:"readyConnections"`
	}
	if err := json.NewDecoder(r).Decode(&body); err != nil || body.ReadyConnections == nil || *body.ReadyConnections < 0 {
		return 0, false
	}
	return *body.ReadyConnections, true
}

// ConnectorUnitName is the connector unit this agent manages for
// instanceID in dir (the openwises- name, or the legacy one while only
// its manifest exists).
func ConnectorUnitName(dir, instanceID string) string { return connectorUnitFor(dir, instanceID) }

// releaseCloudflared matches an OpenWises release's connector program:
// /opt/openwises/releases/<version>/bin/cloudflared or the stable
// /opt/openwises/current/bin/cloudflared.
var releaseCloudflared = regexp.MustCompile(`^/opt/openwises/(releases/[0-9][0-9A-Za-z.+-]*|current)/bin/cloudflared$`)

// sameConnectorBinary (node 1.0.18): an upgrade re-pins the config to the
// new release's cloudflared while the running unit still starts the one of
// the release it was applied under (pilot node 11-23: 1.0.13 binary under a
// 1.0.16 agent, read as not_running, envelope refetched every few minutes).
// Any OpenWises release's connector program counts as this connector.
func sameConnectorBinary(running, want string) bool {
	if running == want {
		return true
	}
	return releaseCloudflared.MatchString(running) && releaseCloudflared.MatchString(want)
}
