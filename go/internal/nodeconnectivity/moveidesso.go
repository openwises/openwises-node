package connectivity

// Node hostname move (owner 2026-11-13): besides the web origin, the
// moderation proxy's IDE sign-in address (MODPROXY_IDE_SSO_URL) names the
// node's public origin. It lives in a moderation proxy drop-in (hand-built
// nodes) or in ~/.config/openwises/jobs.env (installer). On a move the
// exact old value is replaced by the new one and the active moderation
// proxy units are restarted; any other value is left alone.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const ideSSOKey = "MODPROXY_IDE_SSO_URL="

// jobsEnvPath is the installer's jobs.env next to the user unit directory
// (~/.config/systemd/user -> ~/.config/openwises/jobs.env), or "".
func (s *WebOriginService) jobsEnvPath() string {
	const suffix = "/.config/systemd/user"
	d := filepath.Clean(s.dir)
	if !strings.HasSuffix(d, suffix) {
		return ""
	}
	return filepath.Join(strings.TrimSuffix(d, suffix), ".config", "openwises", "jobs.env")
}

// ownedDir reports whether path is a real directory of this account.
func ownedDir(path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uint32(os.Getuid())
}

// rewriteIDESSO replaces the exact old IDE sign-in line in content.
func rewriteIDESSO(content, oldHost, newHost string) (string, bool) {
	oldV, newV := ideSSOKey+"https://"+oldHost, ideSSOKey+"https://"+newHost
	lines := strings.Split(content, "\n")
	changed := false
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case oldV:
			lines[i] = newV
			changed = true
		case `Environment="` + oldV + `"`:
			lines[i] = `Environment="` + newV + `"`
			changed = true
		}
	}
	return strings.Join(lines, "\n"), changed
}

// moveIDESSO rewrites the IDE sign-in address from oldHost to newHost and
// restarts the active moderation proxy units when something changed.
func (s *WebOriginService) moveIDESSO(oldHost, newHost string, deadline time.Time) error {
	var files []string
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var units []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "openwises-modproxy") {
			continue
		}
		switch {
		case strings.HasSuffix(name, ".service"):
			if e.Type().IsRegular() {
				units = append(units, name)
			}
		case strings.HasSuffix(name, ".service.d") && ownedDir(filepath.Join(s.dir, name)):
			confs, err := os.ReadDir(filepath.Join(s.dir, name))
			if err != nil {
				return err
			}
			for _, c := range confs {
				if strings.HasSuffix(c.Name(), ".conf") && c.Type().IsRegular() {
					files = append(files, filepath.Join(s.dir, name, c.Name()))
				}
			}
		}
	}
	if env := s.jobsEnvPath(); env != "" {
		if st, err := os.Lstat(env); err == nil && st.Mode().IsRegular() {
			files = append(files, env)
		}
	}
	changed := false
	for _, f := range files {
		raw, err := s.serviceFile(f, true)
		if err != nil {
			continue // not ours to touch (owner, mode, links)
		}
		next, ok := rewriteIDESSO(string(raw), oldHost, newHost)
		if !ok {
			continue
		}
		if err := s.writeServiceFile(f, []byte(next)); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	if _, err := s.serviceCommand([]string{"daemon-reload"}, deadline, true); err != nil {
		return err
	}
	sort.Strings(units)
	for _, u := range units {
		rc, err := s.serviceCommand([]string{"is-active", "--quiet", u}, deadline, false)
		if err != nil {
			return err
		}
		if rc != 0 {
			continue
		}
		if _, err := s.serviceCommand([]string{"restart", u}, deadline, true); err != nil {
			return err
		}
	}
	return nil
}
