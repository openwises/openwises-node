package instanceweb

// node_home.go — the node's public home and sign-in pages look like
// openwises.com (owner 2026-11-12: 「页面没统一，不美观，为什么这里仍然需要登陆」).
//
//   - Header and footer: the one sitekit chrome (site_chrome.go), the same
//     component and stylesheet as every openwises.com page.
//   - GET / shows the node's name, region and status from the main site's
//     public directory (/network/home.json, fetched in the background and
//     cached) and one button to the main-site node page, where seats are
//     bought, plus the 剩余 N 席 figure. The node shows no plans or prices.
//   - Sign-in is one account for the whole platform: 「用 OpenWises 账号登录」
//     (buyer SSO, portal_sso.go). The node-account form appears only while
//     the main site's buyer sign-in is not live yet, and at the unlinked
//     break-glass address /portal/login?local=1.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// DefaultCenterOrigin is the main site when the centre has not sent its
// origin (node_sso_center) yet.
const DefaultCenterOrigin = "https://openwises.com"

const (
	nodeDirectoryPath  = "/network/home.json"
	nodeDirectoryOK    = 600
	nodeDirectoryRetry = 120
	nodeDirectoryMax   = 1 << 20
)

// centerOrigin is the main site's origin as the centre sent it, else
// openwises.com.
func (a *App) centerOrigin(ctx context.Context) string {
	if a.Store == nil || !a.Store.DBExists() {
		return DefaultCenterOrigin
	}
	v, ok, err := a.Store.KVGet(ctx, kvNodeSSOCenter)
	if err != nil || !ok {
		return DefaultCenterOrigin
	}
	if o := strings.TrimRight(canonicalOrigin(v), "/"); o != "" {
		return o
	}
	return DefaultCenterOrigin
}

// nodeDirInfo is this node's entry in the main site's public directory.
type nodeDirInfo struct {
	TitleZh, TitleEn, CityZh, CityEn, CountryZh, CountryEn, State string
	// Country is the two-letter code for the country badge (no avatar or
	// flag emoji, the same as the main site).
	Country string
	Online  bool
	// SeatsLeft is the main site's 「剩余 N 席」 figure for this node (the
	// number its card and detail page show); SeatsKnown false: none.
	SeatsLeft  int64
	SeatsKnown bool
}

var nodeDir struct {
	sync.Mutex
	key     string
	info    *nodeDirInfo
	at      int64
	ok      bool
	running bool
}

// nodeDirectoryFetch reads the centre's public directory and returns the
// entry for host (nil when the node is not listed). Replaceable in tests.
var nodeDirectoryFetch = func(a *App, center, host string) (*nodeDirInfo, bool) {
	c := &http.Client{Timeout: a.HTTP.Timeout, Transport: a.HTTP.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(center + nodeDirectoryPath)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, nodeDirectoryMax))
	if err != nil {
		return nil, false
	}
	return parseNodeDirectory(raw, host)
}

func parseNodeDirectory(raw []byte, host string) (*nodeDirInfo, bool) {
	var doc struct {
		Groups []struct {
			Country   string `json:"country"`
			CountryZh string `json:"countryZh"`
			CountryEn string `json:"countryEn"`
			Nodes     []struct {
				Domain  string `json:"domain"`
				TitleZh string `json:"titleZh"`
				TitleEn string `json:"titleEn"`
				CityZh  string `json:"cityZh"`
				CityEn  string `json:"cityEn"`
				Country string `json:"country"`
				State   string `json:"state"`
				Online  bool   `json:"online"`
				Has     bool   `json:"seatsHas"`
				Left    int64  `json:"seatsRemaining"`
			} `json:"nodes"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	clip := func(s string) string {
		if r := []rune(strings.TrimSpace(s)); len(r) > 60 {
			return string(r[:60])
		}
		return strings.TrimSpace(s)
	}
	for _, g := range doc.Groups {
		for _, n := range g.Nodes {
			if strings.EqualFold(strings.TrimSpace(n.Domain), host) {
				return &nodeDirInfo{TitleZh: clip(n.TitleZh), TitleEn: clip(n.TitleEn), CityZh: clip(n.CityZh), CityEn: clip(n.CityEn),
					CountryZh: clip(g.CountryZh), CountryEn: clip(g.CountryEn), Country: countryCode(n.Country, g.Country), State: clip(n.State), Online: n.Online,
					SeatsLeft: max(n.Left, 0), SeatsKnown: n.Has}, true
			}
		}
	}
	return nil, true
}

// nodeDirectory returns the cached directory entry (nil until the first
// background read finished or when the node is not listed) and starts a
// refresh when the cache is stale. A page never waits for the centre.
func (a *App) nodeDirectory(center, host string) *nodeDirInfo {
	key := center + "\n" + host
	now := a.nowUnix()
	nodeDir.Lock()
	defer nodeDir.Unlock()
	if nodeDir.key != key {
		nodeDir.key, nodeDir.info, nodeDir.at, nodeDir.ok = key, nil, 0, false
	}
	age := int64(nodeDirectoryRetry)
	if nodeDir.ok {
		age = nodeDirectoryOK
	}
	if now-nodeDir.at >= age && !nodeDir.running {
		nodeDir.running = true
		go func() {
			info, ok := nodeDirectoryFetch(a, center, host)
			nodeDir.Lock()
			if nodeDir.key == key {
				nodeDir.at, nodeDir.ok = a.nowUnix(), ok
				if ok {
					nodeDir.info = info
				}
			}
			nodeDir.running = false
			nodeDir.Unlock()
		}()
	}
	return nodeDir.info
}

// nodeHomeContext is the template data for the node card on GET /.
func (a *App) nodeHomeContext(r *http.Request, center string) map[string]any {
	host := requestHost(r)
	en := a.lang(r) == "en"
	pick := func(zh, enV string) string {
		if en {
			if enV != "" {
				return enV
			}
			return zh
		}
		if zh != "" {
			return zh
		}
		return enV
	}
	title, region, country, status, seats := "", "", "", "online", ""
	if info := a.nodeDirectory(center, host); info != nil {
		// Same figure and wording as the main-site card (directory.SeatsLeftLabel).
		switch {
		case info.SeatsKnown && info.SeatsLeft > 0 && en:
			seats = strconv.FormatInt(info.SeatsLeft, 10) + " seats left"
			if info.SeatsLeft == 1 {
				seats = "1 seat left"
			}
		case info.SeatsKnown && info.SeatsLeft > 0:
			seats = "剩余 " + strconv.FormatInt(info.SeatsLeft, 10) + " 席"
		case en:
			seats = "No seats available"
		default:
			seats = "暂无空席"
		}
		title = pick(info.TitleZh, info.TitleEn)
		city, country := pick(info.CityZh, info.CityEn), pick(info.CountryZh, info.CountryEn)
		switch {
		case city != "" && country != "" && city != country:
			region = city + " · " + country
		default:
			region = city + country
		}
		country = info.Country
		if !info.Online {
			status = "pending"
		}
	}
	lang := "zh"
	if en {
		lang = "en"
	}
	return map[string]any{"node_title": title, "node_region": region, "node_country": country, "node_status": status, "node_seats": seats,
		"node_host": host, "node_plans_url": center + "/network/node/" + url.PathEscape(host) + "?lang=" + lang}
}

// countryCode is the node's two-letter country code (the node's own, else
// its group's); "" for ZZ (unlisted) or anything that is not A-Z twice.
func countryCode(codes ...string) string {
	for _, c := range codes {
		c = strings.ToUpper(strings.TrimSpace(c))
		if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' && c != "ZZ" {
			return c
		}
	}
	return ""
}
