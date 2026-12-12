package nodeinstall

import "fmt"

// Requirements are the minimums of a Linux node host: one source for the
// install card, its troubleshooting text and the 「让 Claude 帮我部署」
// prompt (Kris 11-22), so they never diverge.
var Requirements = struct {
	CPUCores, RAMGB, DiskGB int
	Arch, OS                [2]string // zh, en
}{
	CPUCores: 2, RAMGB: 4, DiskGB: 40,
	Arch: [2]string{"x86_64 或 ARM64", "x86_64 or ARM64"},
	OS:   [2]string{"Ubuntu 22.04+ 或 Debian 12+", "Ubuntu 22.04+ or Debian 12+"},
}

// RequirementsSpec is 「2 核 CPU · 4 GB 内存 · 40 GB」 in one language;
// disk is the word after the size (SSD on the card, free disk in the prompt).
func RequirementsSpec(en bool, disk string) string {
	r := Requirements
	if en {
		return fmt.Sprintf("%d CPU cores · %d GB RAM · %d GB %s", r.CPUCores, r.RAMGB, r.DiskGB, disk)
	}
	return fmt.Sprintf("%d 核 CPU · %d GB 内存 · %d GB %s", r.CPUCores, r.RAMGB, r.DiskGB, disk)
}

// ClaudeDeployPrompt is the ready-made prompt for Claude Code (or any agent
// with a shell) on the target Linux server; command is the freshly minted,
// hash-checked install command. One-time and private: it carries the code.
func ClaudeDeployPrompt(en bool, command string) string {
	r := Requirements
	if en {
		return "Please install an OpenWises node on this Linux server:\n" +
			"1. First check: " + r.Arch[1] + ", at least " + RequirementsSpec(true, "free disk") + ", " + r.OS[1] + ", sudo access, and https://openwises.com reachable. If anything is missing, stop and tell me why.\n" +
			"2. If Docker Engine is missing, install and start it following Docker's official docs for this OS. If it's already installed, leave it alone.\n" +
			"3. Run the command below exactly as written. It verifies the script's SHA-256 first; if that check fails, stop. Don't bypass or edit it:\n" +
			command + "\n" +
			"4. Give me the confirmation link from the output as-is. Don't open it or confirm for me; I'll click \"Confirm connection\" myself.\n" +
			"5. Finish with a short list of what you changed (packages, services, files).\n" +
			"Never print or store any keys or tokens, and don't show the contents of *.env or config files."
	}
	return "请在这台 Linux 服务器上帮我安装 OpenWises 节点：\n" +
		"1. 先检查：" + r.Arch[0] + "、至少 " + RequirementsSpec(false, "可用硬盘") + "，系统 " + r.OS[0] + "，有 sudo 权限，能访问 https://openwises.com 。不满足就停下并说明原因。\n" +
		"2. 如果没有 Docker Engine，按 Docker 官方文档为本系统安装并启动；已经装好就不要改动。\n" +
		"3. 原样运行下面这条命令。它会先校验脚本的 SHA-256；校验失败就停止，不要绕过或修改命令：\n" +
		command + "\n" +
		"4. 把输出里的确认链接原样告诉我。不要替我打开链接或点确认，我自己去点「确认绑定」。\n" +
		"5. 最后简短列出你改动了什么（装了哪些软件包、服务、文件）。\n" +
		"不要打印或保存任何密钥、令牌，也不要显示 *.env 或配置文件的内容。"
}
