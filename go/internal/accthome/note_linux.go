//go:build linux

package accthome

// note_linux.go — what the agent and the Desktop are told about the
// environment (2026-12-11): a managed block in
// ~/.claude/CLAUDE.md and ~/.codex/AGENTS.md, written before the agent
// starts, says that this is the same account's environment and since when,
// or exactly what is missing, so the agent never guesses or asks the user
// whether the machine changed. ~/.openwises/environment.json carries the
// same facts for the Desktop (no secrets).

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"
)

const (
	noteBegin = "<!-- openwises:environment:begin (managed by OpenWises; edits inside are replaced) -->"
	noteEnd   = "<!-- openwises:environment:end -->"
	// EnvironmentFile is the Desktop's copy of the facts, relative to the home.
	EnvironmentFile = ".openwises/environment.json"
)

// noteFiles get the managed block.
var noteFiles = [][2]string{{".claude", "CLAUDE.md"}, {".codex", "AGENTS.md"}}

// missingText explains each missing code (Chinese, English).
var missingText = map[string][2]string{
	"older_seat_homes_not_merged": {
		"此账号更早的席位在本节点上还留有旧的主目录，没有自动合并进来（节点会保留到期满清理）；如果用户提到以前的密钥或工具不见了，原因就是这个，请直接说明，不要猜测。",
		"Older seats of this account still have their own old homes on this node; they were not merged in (the node keeps them until their retention ends). If the user misses earlier keys or tools, this is why: say so plainly, do not guess."},
}

// Environment is ~/.openwises/environment.json.
type Environment struct {
	Schema      int      `json:"schema"`
	AccountHome string   `json:"account_home"`
	Holder      bool     `json:"holder"`
	Seat        string   `json:"seat"`
	Since       string   `json:"since,omitempty"`
	AdoptedFrom string   `json:"adopted_from,omitempty"`
	CarriedFrom string   `json:"carried_from,omitempty"`
	CarriedAt   string   `json:"carried_at,omitempty"`
	Fresh       bool     `json:"fresh"`
	Missing     []string `json:"missing"`
}

func day(unix int64) string {
	if unix <= 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// NoteText is the managed block for a seat. st nil = the seat does not hold
// the account home (a newer seat of the account does).
func NoteText(s Seat, st *State, accountHome string) string {
	var b strings.Builder
	b.WriteString(noteBegin + "\n## 账号环境 / Account environment\n\n")
	switch {
	case st == nil:
		b.WriteString("- 这是同一账号在本节点上的另一个席位；账号环境（密钥、工具、会话）在该账号较新的席位上，本席位使用自己独立的主目录。不要询问用户机器是否更换。\n")
		b.WriteString("  This is another seat of the same account on this node. The account environment (keys, tools, sessions) is with the account's newer seat; this seat has its own separate home. Do not ask the user whether the machine changed.\n")
	case st.CarriedAt > 0:
		b.WriteString("- 同一账号，同一节点：环境自 " + day(st.Since) + " 起一直保留，并已于 " + day(st.CarriedAt) + " 随账号转到当前席位。SSH 密钥、工具链、命令历史、Claude/Codex 会话都在原位，主目录固定为 " + accountHome + "。\n")
		b.WriteString("  Same account, same node: the environment exists since " + day(st.Since) + " and moved with the account to this seat on " + day(st.CarriedAt) + ". SSH keys, toolchains, shell history and Claude/Codex sessions are in place; the home is always " + accountHome + ".\n")
	case st.Fresh:
		b.WriteString("- 这是此账号在本节点上的第一个环境，创建于 " + day(st.Since) + "，起始为空；没有丢失任何东西。之后更换席位时环境会随账号保留，主目录固定为 " + accountHome + "。\n")
		b.WriteString("  This is the account's first environment on this node, created " + day(st.Since) + "; it starts empty and nothing was lost. It stays with the account when the seat changes; the home is always " + accountHome + ".\n")
	default:
		b.WriteString("- 同一账号，同一节点：环境自 " + day(st.Since) + " 起一直保留，没有更换。SSH 密钥、工具链、命令历史、Claude/Codex 会话都在原位，主目录固定为 " + accountHome + "。\n")
		b.WriteString("  Same account, same node: the environment exists since " + day(st.Since) + " and has not changed. SSH keys, toolchains, shell history and Claude/Codex sessions are in place; the home is always " + accountHome + ".\n")
	}
	if st != nil {
		b.WriteString("- 这不是一台新机器：不要重新询问或重新配置已有的环境，也不要问用户机器是否更换。\n")
		b.WriteString("  This is not a new machine: do not re-ask for or rebuild what is already set up, and do not ask the user whether the machine changed.\n")
		if len(st.Missing) == 0 {
			b.WriteString("- 缺失项：无。 / Missing: nothing.\n")
		}
		for _, code := range st.Missing {
			t, ok := missingText[code]
			if !ok {
				t = [2]string{code, code}
			}
			b.WriteString("- 缺失项：" + t[0] + "\n  Missing: " + t[1] + "\n")
		}
	}
	b.WriteString(noteEnd + "\n")
	return b.String()
}

// mergeNote puts block into cur: replaced in place when present, appended
// after a blank line otherwise. The user's own text is kept byte for byte.
func mergeNote(cur []byte, block string) []byte {
	if i := bytes.Index(cur, []byte(noteBegin)); i >= 0 {
		if j := bytes.Index(cur[i:], []byte(noteEnd)); j >= 0 {
			end := i + j + len(noteEnd)
			if end < len(cur) && cur[end] == '\n' {
				end++
			}
			out := append([]byte{}, cur[:i]...)
			out = append(out, block...)
			return append(out, cur[end:]...)
		}
	}
	out := append([]byte{}, cur...)
	if len(out) > 0 {
		if out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(out, '\n')
	}
	return append(out, block...)
}

// writeNotes writes the block and environment.json into home (best effort,
// only when the content changes).
func (m *Manager) writeNotes(home string, s Seat, st *State, accountHome string) {
	root, e := os.OpenRoot(home)
	if e != nil {
		return
	}
	defer root.Close()
	block := NoteText(s, st, accountHome)
	for _, nf := range noteFiles {
		if ensureDir(root, nf[0], s.UID, s.GID) != nil {
			continue
		}
		name := nf[0] + "/" + nf[1]
		var cur []byte
		perm := os.FileMode(0600)
		if info, e := root.Lstat(name); e == nil {
			raw, p, ok := readSmall(root, name)
			if !ok || !info.Mode().IsRegular() {
				continue
			}
			cur, perm = raw, p
		}
		out := mergeNote(cur, block)
		if !bytes.Equal(out, cur) {
			_ = writeOwned(root, name, out, perm, s.UID, s.GID)
		}
	}
	env := Environment{Schema: 1, AccountHome: accountHome, Holder: st != nil, Seat: s.SysUser, Missing: []string{}}
	if st != nil {
		env.Since, env.AdoptedFrom, env.CarriedFrom, env.CarriedAt, env.Fresh = day(st.Since), st.AdoptedFrom, st.CarriedFrom, day(st.CarriedAt), st.Fresh
		env.Missing = append(env.Missing, st.Missing...)
	}
	raw, e := json.MarshalIndent(env, "", " ")
	if e != nil || ensureDir(root, ".openwises", s.UID, s.GID) != nil {
		return
	}
	raw = append(raw, '\n')
	if cur, _, ok := readSmall(root, EnvironmentFile); ok && bytes.Equal(cur, raw) {
		return
	}
	if info, e := root.Lstat(EnvironmentFile); e == nil && !info.Mode().IsRegular() {
		return
	}
	_ = writeOwned(root, EnvironmentFile, raw, 0600, s.UID, s.GID)
}
