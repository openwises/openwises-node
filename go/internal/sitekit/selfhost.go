package sitekit

import (
	_ "embed"
	"encoding/json"
	"html"
	"strings"
)

// selfhost.go — the self-hosting notice and the GitHub link of the site
// chrome (只有使用本站节点才需付费 · 欢迎自行部署节点，
// 自己部署免费; a GitHub icon in the header and footer once the repo is
// public).

// SelfHostPath is the self-hosting guide the notice links to.
const SelfHostPath = "/help/install-node#self-host"

//go:embed site-config.json
var siteConfigJSON []byte

type siteConfig struct {
	// GitHubURL is the public repository. Empty hides the link (the
	// repo is not public yet).
	GitHubURL string `json:"github_url"`
}

var config = func() siteConfig {
	var c siteConfig
	if err := json.Unmarshal(siteConfigJSON, &c); err != nil {
		panic("sitekit: site-config.json: " + err.Error())
	}
	c.GitHubURL = strings.TrimSpace(c.GitHubURL)
	return c
}()

// GitHubURL is the configured github_url ("" = no link anywhere).
func GitHubURL() string { return config.GitHubURL }

const githubIcon = `<svg viewBox="0 0 16 16" width="18" height="18" aria-hidden="true" focusable="false"><path fill="currentColor" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>`

// githubLink is the GitHub icon link of the header or footer; "" while
// github_url is empty.
func githubLink(where string) string {
	u := GitHubURL()
	if u == "" {
		return ""
	}
	return `<a class="owc-gh" data-ow-nav="github" data-ow-gh="` + where + `" href="` + html.EscapeString(u) + `" target="_blank" rel="noopener" aria-label="GitHub" title="GitHub">` + githubIcon + `</a>`
}

// Notice is the slim self-hosting notice above the header. site-chrome.js
// hides it before first paint for 30 days after 关闭 (localStorage), so
// it never shifts the page.
func (c Chrome) Notice() string {
	return `<div class="ow-chrome owc-notice" data-ow-chrome="notice" role="note"><p class="owc-notice-text"><span>` +
		c.t("只有使用本站节点才需付费 · 欢迎自行部署节点，自己部署免费", "You only pay when you use nodes on OpenWises · Running your own node is welcome, and free") +
		`</span> <a href="` + c.ctr() + SelfHostPath + `">` + c.t("如何自行部署 →", "How to run your own node →") + `</a></p>` +
		`<button type="button" class="owc-notice-x" data-ow-notice-close aria-label="` + c.t("关闭提示", "Close notice") + `">×</button></div>`
}
