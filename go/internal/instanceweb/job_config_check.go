package instanceweb

// job_config_check.go (owner 2026-11-14): an IDE job configuration whose
// worker_path does not hash to worker_sha256 makes the root job refuse
// before it installs anything (the startup extension then silently never
// arrives). Checked once at start: a loud log line and one line on the
// admin 状态 page. Startup is never blocked.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// CheckJobConfigs records a warning for each configuration (path "" is
// skipped) whose worker_path is missing or does not match worker_sha256.
func CheckJobConfigs(a *App, paths ...string) {
	var out []string
	for _, p := range paths {
		if w := jobConfigWarning(p); w != "" {
			a.logf("instanceweb: WARNING IDE job configuration %s: %s; the job refuses until both are updated together", p, w)
			out = append(out, filepath.Base(p)+": "+w)
		}
	}
	a.mu.Lock()
	a.jobWarnings = out
	a.mu.Unlock()
}

func jobConfigWarning(p string) string {
	if p == "" {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return "configuration unreadable"
	}
	var c struct {
		WorkerPath   string `json:"worker_path"`
		WorkerSHA256 string `json:"worker_sha256"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return "configuration is not JSON"
	}
	if c.WorkerPath == "" && c.WorkerSHA256 == "" {
		return ""
	}
	f, err := os.Open(c.WorkerPath)
	if err != nil {
		return "worker_path " + c.WorkerPath + " missing"
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "worker_path unreadable"
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != c.WorkerSHA256 {
		return "worker_path sha256 " + got[:12] + " ≠ worker_sha256 " + short(c.WorkerSHA256)
	}
	return ""
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func (a *App) jobConfigWarnings() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.jobWarnings...)
}
