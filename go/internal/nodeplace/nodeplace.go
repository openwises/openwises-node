// Package nodeplace holds the node naming and location rules (-18, Kris
// 2026-11-27):
//
//   - The public name of a node everywhere (homepage 节点实况, /network,
//     /n/ pages, checkout, receipts, mails, the Desktop API and the
//     Stripe / PayRam product names) is 「<CC> <城市> #<no>」, e.g.
//     「VN 河内 #3」 / "VN Hanoi #3"; other languages use the city's
//     English name unless the catalog translates it. The owner's own
//     nickname (nodeconfig node_owner_labels) is never part of it.
//   - A location is one city of the fixed list (cities.go) by id; no free
//     text. It is never derived from an IP address.
//   - A node without a location is 「未设位置 #<no>」, is in no region,
//     continent or country filter, and cannot put a plan on sale
//     (nodeconfig ErrLocationRequired, code location_required).
//   - A test node (「测试节点」) is hidden from every public list, count and
//     buy path; only its owner and the administrators see it (「测试」).
//
// A leaf package (i18n only): directory, nodepath, nodeconfig,
// seatcheckout, portal, liveentry and nodealerts all use it.
package nodeplace

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"openwises/platform/internal/i18n"
)

// City is one row of the canonical city list.
type City struct {
	ID        string // permanent id, "<cc>-<english-slug>" (vn-hanoi)
	Country   string // directory.Countries code
	Continent string // AS, EU, NA, SA, OC, AF
	Zh, En    string
}

var (
	byID      = map[string]City{}
	byCountry = map[string][]City{}
	byName    = map[string]City{} // country + "|" + folded name
)

// aliases are other spellings of a listed city (folded), matched only
// within the same country by Match (migration of existing listings).
var aliases = map[string]string{
	"VN|saigon": "vn-ho-chi-minh-city", "VN|hochiminh": "vn-ho-chi-minh-city", "VN|tphcm": "vn-ho-chi-minh-city", "VN|thanhphohochiminh": "vn-ho-chi-minh-city",
	"VN|danang": "vn-da-nang", "VN|haiphong": "vn-haiphong",
	"IN|bangalore": "in-bengaluru", "IN|delhi": "in-new-delhi", "IN|bombay": "in-mumbai", "IN|calcutta": "in-kolkata", "IN|madras": "in-chennai",
	"UA|kiev": "ua-kyiv", "CN|peking": "cn-beijing", "CN|xian": "cn-xi-an", "CN|西安市": "cn-xi-an",
	"US|newyorkcity": "us-new-york", "US|nyc": "us-new-york", "US|washingtondc": "us-washington", "US|sanjose": "us-san-jose",
	"RU|stpetersburg": "ru-saint-petersburg", "DE|munchen": "de-munich", "DE|frankfurtammain": "de-frankfurt",
	"IT|milano": "it-milan", "IT|roma": "it-rome", "AT|wien": "at-vienna", "CZ|praha": "cz-prague", "PL|warszawa": "pl-warsaw",
	"PT|lisboa": "pt-lisbon", "DK|kobenhavn": "dk-copenhagen", "CH|zurich": "ch-zurich", "BE|bruxelles": "be-brussels",
	"KR|seoulsi": "kr-seoul", "JP|tokyoto": "jp-tokyo", "TH|krungthep": "th-bangkok",
}

func init() {
	for _, c := range cityTable {
		byID[c.ID] = c
		byCountry[c.Country] = append(byCountry[c.Country], c)
		for _, n := range []string{c.Zh, c.En} {
			if k := fold(n); k != "" {
				byName[c.Country+"|"+k] = c
			}
		}
	}
	for k, id := range aliases {
		if c, ok := byID[id]; ok {
			byName[k] = c
		}
	}
}

// Cities is the whole list in source order (grouped by country).
func Cities() []City { return append([]City(nil), cityTable...) }

// CitiesOf is the list of one country (nil when none).
func CitiesOf(country string) []City {
	return append([]City(nil), byCountry[strings.ToUpper(strings.TrimSpace(country))]...)
}

var idRe = regexp.MustCompile(`^[a-z]{2}-[a-z0-9]+(-[a-z0-9]+)*$`)

// Lookup is the city of id (exact id only: no names, no free text).
func Lookup(id string) (City, bool) {
	if len(id) > 64 || !idRe.MatchString(id) {
		return City{}, false
	}
	c, ok := byID[id]
	return c, ok
}

// fold is a name for comparison: NFD without marks, lower case, letters
// and digits only ("Hà Nội" → "hanoi", "Xi'an" → "xian").
func fold(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.TrimSpace(s)) {
		switch {
		case unicode.Is(unicode.Mn, r):
		case r == 'đ' || r == 'Đ':
			b.WriteRune('d')
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// Match maps a stored listing location (country code plus the Chinese and
// English city texts) to a listed city of the same country; ok false when
// neither text names one (the -18 migration reports those, never guesses).
func Match(country, city, cityEn string) (City, bool) {
	cc := strings.ToUpper(strings.TrimSpace(country))
	if len(cc) != 2 {
		return City{}, false
	}
	for _, n := range []string{cityEn, city} {
		k := fold(n)
		if k == "" {
			continue
		}
		if c, ok := byName[cc+"|"+k]; ok {
			return c, true
		}
		// 「河内市」 / "Hanoi City": the bare name.
		for _, suf := range []string{"市", "city"} {
			if t := strings.TrimSuffix(k, suf); t != k && t != "" {
				if c, ok := byName[cc+"|"+t]; ok {
					return c, true
				}
			}
		}
	}
	return City{}, false
}

// Place is a node's location as the public pages show it. CityID is set
// for a city of the list; a listing stored before -18 that matches no city
// keeps its texts (Legacy) until the owner or an administrator picks one.
type Place struct {
	CityID, Country, Continent, CityZh, CityEn string
	Legacy                                     bool
}

// PlaceOfCity is the place of a listed city.
func PlaceOfCity(c City) Place {
	return Place{CityID: c.ID, Country: c.Country, Continent: c.Continent, CityZh: c.Zh, CityEn: c.En}
}

// FromListing is the place of a stored listing row (partner_sites
// country / city / city_en): the matching city, else the stored texts
// (Legacy), else no place (country unset / ZZ / XX and no city).
func FromListing(country, city, cityEn string) Place {
	if c, ok := Match(country, city, cityEn); ok {
		return PlaceOfCity(c)
	}
	cc := strings.ToUpper(strings.TrimSpace(country))
	if len(cc) != 2 || cc == "ZZ" || cc == "XX" {
		return Place{}
	}
	return Place{Country: cc, CityZh: strings.TrimSpace(city), CityEn: strings.TrimSpace(cityEn), Legacy: true}
}

// Set reports whether the node has a location to show (a listed city, or
// a legacy listing with a country). A place that is not Set is
// 「未设位置」 and in no region filter.
func (p Place) Set() bool { return p.CityID != "" || p.Legacy && p.Country != "" }

func zhLang(lang string) bool { return lang == "zh" || strings.HasPrefix(lang, "zh-") }

// NoLocation is 「未设位置」 in lang.
func NoLocation(lang string) string {
	if zhLang(lang) {
		return "未设位置"
	}
	return i18n.T(lang, "No location")
}

// TestBadge is the 「测试」 mark of a test node (owner and admin views).
func TestBadge(lang string) string {
	if zhLang(lang) {
		return "测试"
	}
	return i18n.T(lang, "Test")
}

// CityName is the city of p in lang: the Chinese name for zh, the English
// name for en, the catalog's translation of the English name (else the
// English name) for every other language; "" when none is known.
func (p Place) CityName(lang string) string {
	zh, en := strings.TrimSpace(p.CityZh), strings.TrimSpace(p.CityEn)
	switch {
	case zhLang(lang):
		if zh != "" {
			return zh
		}
		return en
	case en == "":
		return zh
	case lang == "en":
		return en
	}
	return i18n.T(lang, en)
}

// Name is the place part of the label without the country code: the city
// (or 未设位置). Card layouts that show the country code as a badge use
// it with the number next to it.
func (p Place) Name(lang string) string {
	if !p.Set() {
		return NoLocation(lang)
	}
	return p.CityName(lang)
}

// Label is the public name of a node: 「VN 河内 #3」, "VN Hanoi #3",
// 「未设位置 #3」 / "No location #3"; without a number (no <= 0) the
// place alone.
func Label(lang string, p Place, no int64) string {
	var parts []string
	if !p.Set() {
		parts = append(parts, NoLocation(lang))
	} else {
		parts = append(parts, p.Country)
		if c := p.CityName(lang); c != "" {
			parts = append(parts, c)
		}
	}
	if no > 0 {
		parts = append(parts, "#"+strconv.FormatInt(no, 10))
	}
	return strings.Join(parts, " ")
}

// Grouped is the city list grouped by country for a picker: countries in
// the order of names, cities in list order.
func Grouped(countryName func(cc string) string) [][]City {
	ccs := make([]string, 0, len(byCountry))
	for cc := range byCountry {
		ccs = append(ccs, cc)
	}
	sort.SliceStable(ccs, func(i, j int) bool { return countryName(ccs[i]) < countryName(ccs[j]) })
	out := make([][]City, 0, len(ccs))
	for _, cc := range ccs {
		out = append(out, CitiesOf(cc))
	}
	return out
}
