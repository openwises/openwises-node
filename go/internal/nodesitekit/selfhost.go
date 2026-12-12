package sitekit

// selfhost.go — node copy of the centre self-hosting notice (go-centre-85,
// internal/sitekit/selfhost.go; 只有使用本站节点才需付费 ·
// 欢迎自行部署节点，自己部署免费). Same markup, same storage key
// (ow-selfhost-notice-until), so closing it on the centre or a node hides
// it on that origin for 30 days.

// SelfHostPath is the self-hosting guide on the centre.
const SelfHostPath = "/help/install-node#self-host"

// Notice is the slim self-hosting notice above the header.
func (c Chrome) Notice() string {
	return `<div class="ow-chrome owc-notice" data-ow-chrome="notice" role="note"><p class="owc-notice-text"><span>` +
		c.t("只有使用本站节点才需付费 · 欢迎自行部署节点，自己部署免费", "You only pay when you use nodes on OpenWises · Running your own node is welcome, and free") +
		`</span> <a href="` + c.ctr() + SelfHostPath + `">` + c.t("如何自行部署 →", "How to run your own node →") + `</a></p>` +
		`<button type="button" class="owc-notice-x" data-ow-notice-close aria-label="` + c.t("关闭提示", "Close notice") + `">×</button></div>`
}
