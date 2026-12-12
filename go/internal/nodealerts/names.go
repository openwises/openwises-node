package nodealerts

// names.go (-15r, owner Kris): every node alert mail names the node the
// way the owner knows it, never by its instance id or hostname:
//
//	owner label      (none exists in the centre yet; see NodeName)
//	city + number    「河内 #12」 / "Hanoi #12": the listing row's city
//	                 (partner_sites.city / city_en through the node's
//	                 directory domain), else the provisional city from
//	                 the node's time zone (directory.LocaleHintPlace)
//	未命名 #N        "Unnamed #N" when no city is known
//
// N is the node's permanent number (nodeconfig.NodeNumber, the 「#12」 of
// 我的节点 and the admin node pages: assigned once, never reused). The
// English name never carries Chinese characters: a translated mail keeps
// only the lines without them (portal mail_i18n.go), so a Chinese-only
// city falls back to "Unnamed #N" there.

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"openwises/platform/internal/directory"
	"openwises/platform/internal/nodeconfig"
)

// zhEn returns its arguments: a bilingual text pair the i18n extractor
// (cmd/i18n-extract, sibling literals of a Chinese one) can see.
func zhEn(zh, en string) (string, string) { return zh, en }

// cleanName is a city usable inside a mail line ("" when unusable).
func cleanName(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || !utf8.ValidString(v) || utf8.RuneCountInString(v) > 40 || strings.ContainsAny(v, "/<>") {
		return ""
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ""
		}
	}
	return v
}

func hasHan(v string) bool {
	for _, r := range v {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// NodeName is the node's mail name (zh, en); see the file comment.
// hostname is the node's directory domain ("" when none), used only to
// find its listing row. It assigns the permanent number when the node
// has none yet (as 我的节点 does).
func NodeName(db *sql.DB, instanceID, hostname string, now int64) (zh, en string) {
	var cityZH, cityEN string
	if db != nil && hostname != "" {
		var c, ce sql.NullString
		if db.QueryRow(`SELECT city,city_en FROM partner_sites WHERE domain=?`, hostname).Scan(&c, &ce) != nil {
			_ = db.QueryRow(`SELECT city FROM partner_sites WHERE domain=?`, hostname).Scan(&c)
		}
		cityZH, cityEN = cleanName(c.String), cleanName(ce.String)
	}
	if db != nil && cityZH == "" && cityEN == "" {
		if pl, ok := directory.LocaleHintPlace(db, instanceID); ok {
			cityZH, cityEN = cleanName(pl.CityZh), cleanName(pl.CityEn)
		}
	}
	if cityZH == "" {
		cityZH = cityEN
	}
	if cityEN == "" && !hasHan(cityZH) {
		cityEN = cityZH
	}
	if hasHan(cityEN) {
		cityEN = ""
	}
	var no int64
	if db != nil && instanceID != "" {
		if n, err := nodeconfig.NodeNumber(context.Background(), db, instanceID, now); err == nil {
			no = n
		}
	}
	return nodeNameText(cityZH, cityEN, no)
}

// nodeNameText applies the naming rule to known parts (no = 0: none).
func nodeNameText(cityZH, cityEN string, no int64) (zh, en string) {
	num := ""
	if no > 0 {
		n := strconv.FormatInt(no, 10)
		zh, en = zhEn("未命名 #"+n, "Unnamed #"+n)
		num = " #" + n
	} else {
		zh, en = zhEn("未命名", "Unnamed")
	}
	if cityZH != "" {
		zh = cityZH + num
	}
	if cityEN != "" {
		en = cityEN + num
	}
	return zh, en
}
