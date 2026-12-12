//go:build linux

package ide

// Agent guide (owner 2026-11-21): a buyer asked Claude 「加载onedrive」 and got
// rclone / upload / claude.ai-connector options. Every seat gets a short,
// managed block in ~/.claude/CLAUDE.md (Claude Code) and ~/.codex/AGENTS.md
// (Codex) that says how files reach an OpenWises workspace. The block sits
// between markers and is the only part ever rewritten; the user's own text
// around it is kept. Written at provision and at every IDE start with the
// CLI shims, and for existing seats by ide-settings-migrate -cli-shims.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"syscall"
)

const (
	agentGuideBegin = "<!-- openwises:workspace-guide:begin (managed by OpenWises; edits inside are replaced) -->"
	agentGuideEnd   = "<!-- openwises:workspace-guide:end -->"
)

// AgentGuide is the managed block (Chinese and English).
const AgentGuide = agentGuideBegin + `
## OpenWises 云端工作区 / OpenWises cloud workspace

- 这是 OpenWises 云端工作区（远程 Linux 服务器），不是用户自己的电脑。
  This is an OpenWises cloud workspace (a remote Linux server), not the user's own computer.
- 用户电脑上的文件夹（包括 OneDrive、iCloud、Dropbox 等同步盘里的文件夹）通过 OpenWises 桌面端的
  「项目或文件夹 / 打开本地文件夹」同步到这里的 ~/workspace/<文件夹名>。
  Folders on the user's computer (OneDrive, iCloud, Dropbox folders included) reach ~/workspace/<name>
  through OpenWises Desktop: 「项目或文件夹 / 打开本地文件夹」 (Projects or folders / Open local folder).
- 需要用户本地或网盘里的文件时：请用户在 OpenWises 桌面端选择那个文件夹，同步完成后到 ~/workspace 下读取。
  不要安装 rclone、不要挂载网盘，也不要建议 claude.ai 连接器或其他上传方式。
  When local or cloud-drive files are needed: ask the user to pick that folder in OpenWises Desktop, then read
  it under ~/workspace once synced. Never install rclone or mount cloud drives, and do not suggest claude.ai
  connectors or other upload routes.
- 用用户使用的语言回答；只给必要的选择，不要列出一堆方案。
  Reply in the user's language; offer only the choices that matter.
` + agentGuideEnd + "\n"

// mergeAgentGuide puts the managed block into cur: replaced in place when
// present, appended (after a blank line) otherwise. cur's other text is
// kept byte for byte.
func mergeAgentGuide(cur []byte) []byte {
	b := bytes.Index(cur, []byte(agentGuideBegin))
	if b >= 0 {
		if e := bytes.Index(cur[b:], []byte(agentGuideEnd)); e >= 0 {
			end := b + e + len(agentGuideEnd)
			if end < len(cur) && cur[end] == '\n' {
				end++
			}
			out := append([]byte{}, cur[:b]...)
			out = append(out, AgentGuide...)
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
	return append(out, AgentGuide...)
}

// EnsureAgentGuides writes the guide block into ~/.claude/CLAUDE.md and
// ~/.codex/AGENTS.md (creating the folders and files as the user's own).
func EnsureAgentGuides(home ManagedHome) error {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	root := os.NewFile(uintptr(fd), "ide-home")
	defer root.Close()
	if info, e := root.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrSettingsUnsafe
	}
	var first error
	for _, t := range [][2]string{{".claude", "CLAUDE.md"}, {".codex", "AGENTS.md"}} {
		if e := ensureGuideFile(root, t[0], t[1], home); e != nil && first == nil {
			first = e
		}
	}
	return first
}

func ensureGuideFile(root *os.File, sub, name string, home ManagedHome) error {
	if e := syscall.Mkdirat(int(root.Fd()), sub, 0o700); e == nil {
		if e = syscall.Fchownat(int(root.Fd()), sub, home.UID, home.GID, 0x100); e != nil {
			return e
		}
	} else if !errors.Is(e, syscall.EEXIST) {
		return e
	}
	dir, e := openOwnedDir(int(root.Fd()), sub, home)
	if e != nil {
		return e
	}
	defer dir.Close()
	cur, e := readOwnedFile(dir, name, home, 256<<10)
	if e != nil && !errors.Is(e, syscall.ENOENT) {
		return e // not a plain file of the user's: left alone
	}
	next := mergeAgentGuide(cur)
	if e == nil && bytes.Equal(next, cur) {
		return nil
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".openwises-guide-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, next, home, 0o644); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), name); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	return nil
}
