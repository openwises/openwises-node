package directory

import (
	"strconv"
	"strings"

	"openwises/platform/internal/nodepath"
)

// home_board.go — the homepage 「节点实况」 widget data (-15w, Kris
// 2026-11-23): one tab per continent that holds a real node or a 「即将开放」
// place, in the directory's continent order. Every listed node of the
// continent rides in the payload; the page draws at most 4 rows per tab at
// random on each load (online first, then 暂无空席, then 离线), fills with
// places only when fewer than 4 real nodes exist, and always keeps the
// visitor's own subscribed node. Nothing here comes from IP or location.

// HomeBoardMax is the widget's fixed row count per tab.
const HomeBoardMax = 4

// HomeBoardNode is one real node on the widget.
type HomeBoardNode struct {
	// Domain is internal (-15x: never in the public JSON); the page
	// addresses the node by NodeNo / Path and probes it through Probe.
	Domain  string `json:"-"`
	NodeNo  int64  `json:"nodeNo"`
	Path    string `json:"path"`
	Probe   string `json:"probe"`
	TitleZh string `json:"titleZh"`
	TitleEn string `json:"titleEn"`
	Country string `json:"country"`
	// Status is the /network/ card chip: online | full (暂无空席) | offline.
	Status string `json:"status"`
	// Seat figures and the lowest plan (-15c1 价格 / 席位 / 可用 columns),
	// the same values the sharer index uses (homeNode): seatsHas false
	// shows 「—」; starting is null without plans or while offline.
	SeatsHas       bool       `json:"seatsHas"`
	SeatsTotal     int64      `json:"seatsTotal"`
	SeatsRemaining int64      `json:"seatsRemaining"`
	Starting       *HomeOffer `json:"starting"`
}

// HomeBoardPlace is one 「即将开放」 place on the widget.
type HomeBoardPlace struct {
	ID      string `json:"id"`
	Code    string `json:"code"`
	NameZh  string `json:"nameZh"`
	NameEn  string `json:"nameEn"`
	Country string `json:"country"`
}

// HomeBoardTab is one continent tab.
type HomeBoardTab struct {
	Key    string           `json:"key"`
	Zh     string           `json:"zh"`
	En     string           `json:"en"`
	Online int              `json:"online"`
	Nodes  []HomeBoardNode  `json:"nodes"`
	Places []HomeBoardPlace `json:"placeholders"`
}

// HomeBoard is the widget payload. Default is the tab opened first: the
// signed-in visitor's subscribed-node continent (ApplyOwn), else the
// continent with the most online nodes. Own lists the visitor's subscribed
// listed nodes by node number (-15x: never hosts; absent signed out).
type HomeBoard struct {
	Default string         `json:"default"`
	Tabs    []HomeBoardTab `json:"continents"`
	Own     []int64        `json:"own,omitempty"`
}

// homeBoard builds the tabs from the listed rows (seats left applied), the
// reported plans by domain and the enabled places.
func homeBoard(rows []SiteRow, live map[string]NodeLive, nums map[string]int64, counts map[[2]string]int, places []Placeholder, offers map[string][]HomeOffer) HomeBoard {
	byKey := map[string]*HomeBoardTab{}
	tab := func(key string) *HomeBoardTab {
		if t, ok := byKey[key]; ok {
			return t
		}
		zh, en, _ := ContinentName(key)
		t := &HomeBoardTab{Key: key, Zh: zh, En: en, Nodes: []HomeBoardNode{}, Places: []HomeBoardPlace{}}
		byKey[key] = t
		return t
	}
	for _, row := range rows {
		if row.NodeNo <= 0 {
			row.NodeNo = nums[strings.ToLower(row.Domain)]
		}
		enRow := row
		if strings.TrimSpace(row.CityEn) != "" {
			enRow.City = strings.TrimSpace(row.CityEn)
		}
		n := counts[[2]string{row.Country, strings.TrimSpace(row.City)}]
		lv := live[row.Domain]
		hn := homeNode(row, lv, counts, offers[row.Domain])
		t := tab(contOf(row.Country))
		no := row.NodeNo
		if no <= 0 {
			no = nums[strings.ToLower(row.Domain)]
		}
		t.Nodes = append(t.Nodes, HomeBoardNode{
			Domain:         row.Domain,
			NodeNo:         no,
			Path:           nodepath.Path(no, RowSlug(row)),
			Probe:          nodepath.ProbePath(no),
			TitleZh:        numberedTitle(CardTitle(row, false, n), no),
			TitleEn:        numberedTitle(CardTitle(enRow, true, n), no),
			Country:        strings.ToUpper(strings.TrimSpace(row.Country)),
			Status:         CardStatus(row, lv),
			SeatsHas:       hn.SeatsHas,
			SeatsTotal:     hn.SeatsTotal,
			SeatsRemaining: hn.SeatsRemaining,
			Starting:       hn.Starting,
		})
		if lv.Online {
			t.Online++
		}
	}
	for _, p := range places {
		t := tab(ContinentOf(p.Country))
		t.Places = append(t.Places, HomeBoardPlace{ID: p.ID, Code: PlaceholderCode(p), NameZh: PlaceholderName(p, false),
			NameEn: PlaceholderName(p, true), Country: strings.ToUpper(strings.TrimSpace(p.Country))})
	}
	out := HomeBoard{Tabs: []HomeBoardTab{}}
	best := -1
	for _, c := range Continents {
		t, ok := byKey[c.Key]
		if !ok {
			continue
		}
		out.Tabs = append(out.Tabs, *t)
		if t.Online > best {
			best, out.Default = t.Online, t.Key
		}
	}
	return out
}

// ApplyOwn records the visitor's subscribed nodes (domains in any case,
// in subscription order) that are listed on the board with a node
// number, as node numbers (-15x), and opens the first one's continent by
// default.
func (b *HomeBoard) ApplyOwn(domains []string) {
	type spot struct {
		key string
		no  int64
	}
	where := map[string]spot{}
	for _, t := range b.Tabs {
		for _, n := range t.Nodes {
			if n.NodeNo > 0 {
				where[strings.ToLower(n.Domain)] = spot{t.Key, n.NodeNo}
			}
		}
	}
	seen := map[int64]bool{}
	for _, d := range domains {
		at, ok := where[strings.ToLower(strings.TrimSpace(d))]
		if !ok || seen[at.no] {
			continue
		}
		if len(b.Own) == 0 {
			b.Default = at.key
		}
		seen[at.no] = true
		b.Own = append(b.Own, at.no)
	}
}

// numberedTitle is a board / homepage title with the node number: the
// country code shows as a badge before it, so the row reads as the -18
// public name 「VN 河内 #3」.
func numberedTitle(title string, no int64) string {
	if no <= 0 || title == "" {
		return title
	}
	return title + " #" + strconv.FormatInt(no, 10)
}
