package nodeconfig

// relays_ssh.go — 一键部署 / 升级 / 重启 / 测试连接 of a relay over SSH
// (-15s). A job runs in the background of the customer plane; its steps
// (short texts, never the code, password or key) are stored in relay_jobs
// for the admin page. The SSH login is the sealed relay_meta.ssh_secret,
// opened only inside the job. The server's host key is pinned on the first
// connection (relay_meta.ssh_hostkey) and must match afterwards.
//
//	test     connect, record the host key, check root/sudo, systemd, curl, python3
//	install  fresh one-time code, then the repo's install.sh with --code over stdin
//	upgrade  install.sh without a code (reads /relay/v1/release)
//	restart  systemctl restart ow-relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// relayJobTimeout bounds one job.
const relayJobTimeout = 10 * time.Minute

var relayJobMu sync.Mutex
var relayJobRunning = map[string]bool{}

func parseRelaySigner(pem string) (ssh.Signer, error) {
	return ssh.ParsePrivateKey([]byte(strings.TrimSpace(pem) + "\n"))
}

type relayJob struct {
	s     *Service
	id    string
	steps []map[string]any
	mu    sync.Mutex
}

func (j *relayJob) step(text string, ok bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.steps = append(j.steps, map[string]any{"at": j.s.now(), "text": relayShort(text, 200), "ok": ok})
	if len(j.steps) > 60 {
		j.steps = j.steps[len(j.steps)-60:]
	}
	raw, _ := json.Marshal(j.steps)
	_, _ = j.s.DB.Exec(`UPDATE relay_jobs SET steps=? WHERE id=?`, string(raw), j.id)
}

func (j *relayJob) finish(state string) {
	_, _ = j.s.DB.Exec(`UPDATE relay_jobs SET state=?,finished=? WHERE id=?`, state, j.s.now(), j.id)
}

// startRelayJob checks the request and starts the job in the background.
func (s *Service) startRelayJob(r RelayInfo, kind, actor string) (string, error) {
	switch kind {
	case "test", "install", "upgrade", "restart":
	default:
		return "", ErrRelayRequest
	}
	m, err := s.relayMeta(r.ID)
	if err != nil {
		return "", err
	}
	if !m.HasSecret || s.RelaySecrets == nil {
		return "", ErrRelayBusy
	}
	relayJobMu.Lock()
	if relayJobRunning[r.ID] {
		relayJobMu.Unlock()
		return "", ErrRelayBusy
	}
	relayJobRunning[r.ID] = true
	relayJobMu.Unlock()
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	jid := "j" + hex.EncodeToString(b)
	now := s.now()
	code := ""
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM relay_jobs WHERE relay_id=? AND started<?`, r.ID, now-30*86400); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO relay_jobs(id,relay_id,kind,state,steps,started,finished,actor) VALUES(?,?,?,?,'[]',?,0,?)`, jid, r.ID, kind, "running", now, actor); err != nil {
			return err
		}
		return relayAudit(tx, actor, "job:"+r.ID+":"+kind+":"+jid, now)
	})
	if err == nil && kind == "install" {
		code, err = s.newRelayCode(r.ID, actor, now)
	}
	if err != nil {
		relayJobMu.Lock()
		delete(relayJobRunning, r.ID)
		relayJobMu.Unlock()
		return "", err
	}
	j := &relayJob{s: s, id: jid}
	go func() {
		defer func() {
			relayJobMu.Lock()
			delete(relayJobRunning, r.ID)
			relayJobMu.Unlock()
		}()
		state := "done"
		if err := s.runRelayJob(j, r, m, kind, code); err != nil {
			j.step(relayRedact(relayErrText(err), code), false)
			state = "failed"
		}
		j.finish(state)
	}()
	return jid, nil
}

func relayRedact(s, code string) string {
	if code != "" {
		s = strings.ReplaceAll(s, code, "owr…")
	}
	return s
}

// relaySSHTarget is the address the job connects to: the entered IP, else
// the relay host name.
func relaySSHTarget(r RelayInfo, m RelayMeta) string {
	host := m.IP
	if host == "" {
		host, _ = relayHostPort(r.URL)
	}
	port := m.SSHPort
	if port <= 0 {
		port = 22
	}
	return net.JoinHostPort(host, strconv.FormatInt(port, 10))
}

func (s *Service) relaySSHConfig(r RelayInfo, m RelayMeta) (*ssh.ClientConfig, error) {
	var sealed string
	if err := s.DB.QueryRow(`SELECT ssh_secret FROM relay_meta WHERE id=?`, r.ID).Scan(&sealed); err != nil || sealed == "" {
		return nil, errors.New("no SSH login saved")
	}
	plain, err := s.RelaySecrets.CipherDecrypt(sealed)
	if err != nil {
		return nil, errors.New("the saved SSH login cannot be opened; enter it again")
	}
	var auth ssh.AuthMethod
	if m.SSHKind == "key" {
		signer, err := parseRelaySigner(string(plain))
		if err != nil {
			return nil, errors.New("the saved SSH key is not usable")
		}
		auth = ssh.PublicKeys(signer)
	} else {
		pw := string(plain)
		auth = ssh.Password(pw)
	}
	for i := range plain {
		plain[i] = 0
	}
	user := m.SSHUser
	if user == "" {
		user = relayDefaultUser
	}
	pinned := m.SSHHostKey
	return &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth}, Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if pinned == "" {
				_, err := s.DB.Exec(`UPDATE relay_meta SET ssh_hostkey=? WHERE id=? AND ssh_hostkey=''`, fp, r.ID)
				return err
			}
			if fp != pinned {
				return errors.New("the server's SSH host key changed (pinned " + pinned + ", got " + fp + "); check the server, then clear and re-enter the SSH login")
			}
			return nil
		},
	}, nil
}

func (s *Service) runRelayJob(j *relayJob, r RelayInfo, m RelayMeta, kind, code string) error {
	ctx, cancel := context.WithTimeout(context.Background(), relayJobTimeout)
	defer cancel()
	cfg, err := s.relaySSHConfig(r, m)
	if err != nil {
		return err
	}
	addr := relaySSHTarget(r, m)
	j.step("connect "+addr, true)
	dial := s.RelaySSHDial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) { return relayDialContext(ctx, "tcp", addr) }
	}
	conn, err := dial(ctx, addr)
	if err != nil {
		return errors.New("cannot reach " + addr + ": " + relayErrText(err))
	}
	defer conn.Close()
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return errors.New("SSH sign-in failed: " + relayErrText(err))
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	j.step("signed in as "+cfg.User, true)
	sudo := ""
	if cfg.User != "root" {
		sudo = "sudo -n "
	}
	origin := strings.TrimRight(s.Origin, "/")
	host, _ := relayHostPort(r.URL)
	tls := m.TLSMode
	if tls == "" {
		tls = relayTLSFiles
	}
	var cmd string
	var stdin []byte
	switch kind {
	case "test":
		cmd = sudo + `sh -c 'printf "os %s\n" "$(uname -sm)"; [ "$(id -u)" = 0 ] && echo "root ok"; for c in systemctl curl python3; do command -v $c >/dev/null && echo "$c ok" || echo "$c missing"; done; systemctl is-active ow-relay 2>/dev/null | sed "s/^/ow-relay /"'`
	case "install", "upgrade":
		cmd = sudo + "sh -s -- --centre " + origin + " --host " + host + " --tls " + tls
		if kind == "install" {
			cmd += " --code " + code
		}
		stdin = relayInstallScript
		j.step("run install.sh ("+kind+")", true)
	case "restart":
		cmd = sudo + "sh -c 'systemctl restart ow-relay && sleep 2 && systemctl is-active ow-relay | sed \"s/^/ow-relay /\"'"
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	out, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start(cmd); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-done:
		}
	}()
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		line = strings.TrimPrefix(line, "ow-relay install: ")
		if line != "" {
			j.step(relayRedact(line, code), true)
		}
	}
	err = sess.Wait()
	close(done)
	if err != nil {
		last := ""
		for _, l := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
			if t := strings.TrimSpace(l); t != "" {
				last = t
			}
		}
		if last == "" {
			last = relayErrText(err)
		}
		return errors.New(kind + " failed: " + relayRedact(relayShort(last, 160), code))
	}
	if kind != "test" {
		pc, pcancel := context.WithTimeout(context.Background(), relayCallTimeout)
		if _, perr := s.pollRelay(pc, r); perr == nil {
			j.step("relay answers its stats", true)
		} else {
			j.step("relay stats not reachable yet: "+relayErrText(perr), false)
		}
		pcancel()
	}
	return nil
}
