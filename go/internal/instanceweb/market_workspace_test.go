package instanceweb

// OpenWises Desktop, node side (market_workspace.go): the workspace
// report of main-site seats and the centre-signed SSH key form.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type wsHost struct {
	IdeHost
	got []string
}

func (h *wsHost) InstallPubkey(_ context.Context, username, pubkey string) error {
	h.got = append(h.got, username+" "+pubkey)
	return nil
}

const wsTestPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl buyer@laptop"

type wsFile struct {
	SchemaVersion int              `json:"schema_version"`
	GeneratedAt   int64            `json:"generated_at"`
	HostKeys      []map[string]any `json:"host_keys"`
	Seats         []struct {
		SeatRef     string         `json:"seat_ref"`
		SSH         map[string]any `json:"ssh"`
		Fingerprint string         `json:"public_key_fingerprint"`
		Workspace   string         `json:"workspace"`
		Missing     []string       `json:"missing"`
	} `json:"seats"`
}

func readWorkspaces(t *testing.T, a *App) wsFile {
	t.Helper()
	if err := a.WriteSeatWorkspaces(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.PlatformOrdersDir, seatWorkspacesName))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(a.PlatformOrdersDir, seatWorkspacesName)); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	var f wsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk-market-test") || strings.Contains(string(raw), marketSecret) || strings.Contains(string(raw), marketBuyer) {
		t.Fatal("secret material in workspaces.json")
	}
	return f
}

func TestMarketWorkspaceReportAndSSHKey(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	// No market seats yet: nothing to write.
	if err := a.WriteSeatWorkspaces(ctx); err != nil {
		t.Fatal(err)
	}
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	other := seatRefN("8")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b2"), other, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant 2: %q %v", state, err)
	}
	a.Settings.SSHEnabled = true
	a.Settings.SSHHost = "ssh.node.example"
	a.Settings.SSHPort = 2222
	a.LookupHome = func(name string) (string, bool) { return "/home/" + name, true }
	host := &wsHost{}
	IdeSetHost(a, host)
	t.Cleanup(func() { IdeSetHost(a, nil) })
	keyFile := filepath.Join(t.TempDir(), "ssh_host_ed25519_key.pub")
	if err := os.WriteFile(keyFile, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@node\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLATFORM_SSH_HOST_KEYS", keyFile+",/nonexistent/key.pub,relative.pub")
	blob, _ := base64.StdEncoding.DecodeString("AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl")
	sum := sha256.Sum256(blob)
	wantFP := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")

	f := readWorkspaces(t, a)
	if f.SchemaVersion != 1 || f.GeneratedAt != now || len(f.Seats) != 2 || len(f.HostKeys) != 1 || f.HostKeys[0]["sha256"] != wantFP || f.HostKeys[0]["type"] != "ssh-ed25519" {
		t.Fatalf("report %+v", f)
	}
	var mine = -1
	for i, s := range f.Seats {
		if s.SeatRef == seat {
			mine = i
		}
	}
	s := f.Seats[mine]
	user := a.Settings.SSHUserPrefix + "mk_" + seat[4:16]
	if s.SSH["host"] != "ssh.node.example" || s.SSH["port"].(float64) != 2222 || s.SSH["username"] != user ||
		s.Workspace != "/home/"+user+"/workspace" || s.Fingerprint != "" || len(s.Missing) != 1 || s.Missing[0] != "ssh_public_key_missing" {
		t.Fatalf("seat %+v", s)
	}

	// The SSH key form: no API key, one form.
	link := marketURL(seat, "sshkey", now+300, strings.Repeat("4d", 16), marketSecret)
	rec := marketGet(a, link)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `name="pubkey"`) || !strings.Contains(body, "Workspace SSH key") || strings.Contains(body, "sk-market-test") ||
		strings.Contains(body, a.Settings.GatewayPublicURL) || strings.Count(chromeNoticeRE.ReplaceAllString(body, ""), "<button") != 1 {
		t.Fatalf("form: %d %s", rec.Code, body)
	}
	// A reveal link is not an SSH key link and the other way round.
	if rec := marketPost(a, strings.Replace(link, "act=sshkey", "act=reveal", 1), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("act swapped: %d", rec.Code)
	}
	rec = marketPost(a, link, map[string][]string{"pubkey": {wsTestPubkey}})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "SSH public key saved") || strings.Contains(rec.Body.String(), "sk-market-test") || len(host.got) != 1 ||
		!strings.HasPrefix(host.got[0], "mk_"+seat[4:16]+" ssh-ed25519 ") {
		t.Fatalf("save: %d %v %s", rec.Code, host.got, rec.Body.String())
	}
	if rec := marketPost(a, link, map[string][]string{"pubkey": {wsTestPubkey}}); rec.Code != http.StatusForbidden || len(host.got) != 1 {
		t.Fatalf("replay: %d", rec.Code)
	}
	if rec.Header().Get("X-OpenWises-SSH-Ready") != "1" || rec.Header().Get("X-OpenWises-SSH-Key-Fingerprint") != wantFP {
		t.Fatalf("ready headers %v", rec.Header())
	}
	// 1.0.18: the key save asks the agent for an early exchange
	if _, err := os.Stat(filepath.Join(a.PlatformOrdersDir, exchangeNowName)); err != nil {
		t.Fatalf("no exchange-now after the key: %v", err)
	}
	// an unchanged pass drops none; a changed seat does
	_ = os.Remove(filepath.Join(a.PlatformOrdersDir, exchangeNowName))
	if err := a.WriteSeatWorkspaces(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.PlatformOrdersDir, exchangeNowName)); !os.IsNotExist(err) {
		t.Fatal("exchange-now on an unchanged pass")
	}
	f = readWorkspaces(t, a)
	for _, s := range f.Seats {
		if s.SeatRef == seat && (s.Fingerprint != wantFP || len(s.Missing) != 0) {
			t.Fatalf("after key %+v", s)
		}
		if s.SeatRef == other && s.Fingerprint != "" {
			t.Fatal("key landed on the other seat")
		}
	}
	// Invalid key text: refused, nothing installed.
	rec = marketPost(a, marketURL(other, "sshkey", now+300, strings.Repeat("5e", 16), marketSecret), map[string][]string{"pubkey": {"not a key"}})
	if rec.Code != http.StatusConflict || len(host.got) != 1 {
		t.Fatalf("bad key: %d %v", rec.Code, host.got)
	}
	// Without the SSH route there is no form.
	a.Settings.SSHEnabled = false
	if rec := marketGet(a, marketURL(other, "sshkey", now+300, strings.Repeat("6f", 16), marketSecret)); rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), `name="pubkey"`) {
		t.Fatalf("no ssh: %d", rec.Code)
	}
	f = readWorkspaces(t, a)
	for _, s := range f.Seats {
		if !strings.Contains(strings.Join(s.Missing, ","), "ssh_not_allowed") {
			t.Fatalf("ssh off %+v", s)
		}
	}
	// Host keys can be switched off; malformed values are never written.
	t.Setenv("PLATFORM_SSH_HOST_KEYS", "off")
	a.LookupHome = func(name string) (string, bool) { return "/home/a b/" + name, true }
	f = readWorkspaces(t, a)
	if len(f.HostKeys) != 0 || f.Seats[0].Workspace != "" {
		t.Fatalf("off / blanked %+v", f)
	}
}
