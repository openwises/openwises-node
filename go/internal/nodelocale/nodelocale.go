package nodelocale

// Package nodelocale — the IANA time zone / locale a node sends (agent
// 1.0.15+ "tz" in its enrolment, install-config and node-config
// requests; the Desktop deploy flow "tz" + "locale"), validated, stored
// in node_locale_hints and mapped to a provisional listing location
// (Kris 2026-11-22: a sharer never fixes node settings by hand). Never
// derived from an IP address. A leaf package: hubroutes, nodeconfig,
// portal and directory all use it.

import (
	"database/sql"
	"regexp"
	"strings"
)

// Place is the country (directory.Countries code) and city of a zone.
type Place struct {
	Country, CityZh, CityEn string
}

var tzRe = regexp.MustCompile(`^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$`)

// CleanTimezone is v as an IANA zone name, or "" when it is not a string
// of the accepted shape (old or unknown senders are ignored, never refused).
func CleanTimezone(v any) string {
	s, ok := v.(string)
	if !ok || len(s) > 64 || !tzRe.MatchString(s) {
		return ""
	}
	return s
}

var localeRe = regexp.MustCompile(`^[A-Za-z]{2,3}([_-][A-Za-z0-9]{2,8}){0,2}$`)

// CleanLocale is v as a BCP 47 / POSIX locale tag ("zh-CN", "en_US"), or "".
func CleanLocale(v any) string {
	s, ok := v.(string)
	if !ok || len(s) > 35 || !localeRe.MatchString(s) {
		return ""
	}
	return s
}

// tzPlaces maps common zones to a listed country and a city. Zones of
// countries outside Countries are left out (no provisional location).
var tzPlaces = map[string]Place{
	// Asia
	"Asia/Shanghai": {"CN", "上海", "Shanghai"}, "Asia/Chongqing": {"CN", "重庆", "Chongqing"}, "Asia/Chungking": {"CN", "重庆", "Chongqing"},
	"Asia/Harbin": {"CN", "哈尔滨", "Harbin"}, "Asia/Urumqi": {"CN", "乌鲁木齐", "Urumqi"}, "Asia/Kashgar": {"CN", "喀什", "Kashgar"},
	"PRC": {"CN", "上海", "Shanghai"}, "Asia/Beijing": {"CN", "北京", "Beijing"},
	"Asia/Hong_Kong": {"HK", "香港", "Hong Kong"}, "Hongkong": {"HK", "香港", "Hong Kong"},
	"Asia/Taipei": {"TW", "台北", "Taipei"}, "ROC": {"TW", "台北", "Taipei"},
	"Asia/Macau": {"MO", "澳门", "Macao"}, "Asia/Macao": {"MO", "澳门", "Macao"},
	"Asia/Tokyo": {"JP", "东京", "Tokyo"}, "Japan": {"JP", "东京", "Tokyo"},
	"Asia/Seoul": {"KR", "首尔", "Seoul"}, "ROK": {"KR", "首尔", "Seoul"},
	"Asia/Singapore": {"SG", "新加坡", "Singapore"}, "Singapore": {"SG", "新加坡", "Singapore"},
	"Asia/Kuala_Lumpur": {"MY", "吉隆坡", "Kuala Lumpur"}, "Asia/Kuching": {"MY", "古晋", "Kuching"},
	"Asia/Bangkok":     {"TH", "曼谷", "Bangkok"},
	"Asia/Ho_Chi_Minh": {"VN", "胡志明市", "Ho Chi Minh City"}, "Asia/Saigon": {"VN", "胡志明市", "Ho Chi Minh City"}, "Asia/Hanoi": {"VN", "河内", "Hanoi"},
	"Asia/Jakarta": {"ID", "雅加达", "Jakarta"}, "Asia/Makassar": {"ID", "望加锡", "Makassar"}, "Asia/Jayapura": {"ID", "查亚普拉", "Jayapura"}, "Asia/Pontianak": {"ID", "坤甸", "Pontianak"},
	"Asia/Manila":  {"PH", "马尼拉", "Manila"},
	"Asia/Kolkata": {"IN", "加尔各答", "Kolkata"}, "Asia/Calcutta": {"IN", "加尔各答", "Kolkata"},
	"Asia/Karachi": {"PK", "卡拉奇", "Karachi"},
	"Asia/Dhaka":   {"BD", "达卡", "Dhaka"}, "Asia/Dacca": {"BD", "达卡", "Dhaka"},
	"Asia/Colombo":    {"LK", "科伦坡", "Colombo"},
	"Asia/Phnom_Penh": {"KH", "金边", "Phnom Penh"},
	"Asia/Yangon":     {"MM", "仰光", "Yangon"}, "Asia/Rangoon": {"MM", "仰光", "Yangon"},
	"Asia/Vientiane":   {"LA", "万象", "Vientiane"},
	"Asia/Brunei":      {"BN", "斯里巴加湾市", "Bandar Seri Begawan"},
	"Asia/Ulaanbaatar": {"MN", "乌兰巴托", "Ulaanbaatar"}, "Asia/Ulan_Bator": {"MN", "乌兰巴托", "Ulaanbaatar"},
	"Asia/Kathmandu": {"NP", "加德满都", "Kathmandu"}, "Asia/Katmandu": {"NP", "加德满都", "Kathmandu"},
	"Asia/Almaty": {"KZ", "阿拉木图", "Almaty"}, "Asia/Qostanay": {"KZ", "科斯塔奈", "Kostanay"}, "Asia/Aqtobe": {"KZ", "阿克托别", "Aktobe"},
	"Asia/Tashkent": {"UZ", "塔什干", "Tashkent"}, "Asia/Samarkand": {"UZ", "撒马尔罕", "Samarkand"},
	"Asia/Dubai":     {"AE", "迪拜", "Dubai"},
	"Asia/Riyadh":    {"SA", "利雅得", "Riyadh"},
	"Asia/Qatar":     {"QA", "多哈", "Doha"},
	"Asia/Kuwait":    {"KW", "科威特城", "Kuwait City"},
	"Asia/Jerusalem": {"IL", "耶路撒冷", "Jerusalem"}, "Asia/Tel_Aviv": {"IL", "特拉维夫", "Tel Aviv"}, "Israel": {"IL", "耶路撒冷", "Jerusalem"},
	"Europe/Istanbul": {"TR", "伊斯坦布尔", "Istanbul"}, "Asia/Istanbul": {"TR", "伊斯坦布尔", "Istanbul"}, "Turkey": {"TR", "伊斯坦布尔", "Istanbul"},
	// Europe
	"Europe/London": {"GB", "伦敦", "London"}, "GB": {"GB", "伦敦", "London"},
	"Europe/Dublin": {"IE", "都柏林", "Dublin"}, "Eire": {"IE", "都柏林", "Dublin"},
	"Europe/Paris":  {"FR", "巴黎", "Paris"},
	"Europe/Berlin": {"DE", "柏林", "Berlin"}, "Europe/Busingen": {"DE", "比辛根", "Büsingen"},
	"Europe/Amsterdam":  {"NL", "阿姆斯特丹", "Amsterdam"},
	"Europe/Brussels":   {"BE", "布鲁塞尔", "Brussels"},
	"Europe/Luxembourg": {"LU", "卢森堡", "Luxembourg"},
	"Europe/Zurich":     {"CH", "苏黎世", "Zurich"},
	"Europe/Vienna":     {"AT", "维也纳", "Vienna"},
	"Europe/Rome":       {"IT", "罗马", "Rome"},
	"Europe/Madrid":     {"ES", "马德里", "Madrid"}, "Atlantic/Canary": {"ES", "拉斯帕尔马斯", "Las Palmas"},
	"Europe/Lisbon": {"PT", "里斯本", "Lisbon"}, "Portugal": {"PT", "里斯本", "Lisbon"},
	"Europe/Athens":      {"GR", "雅典", "Athens"},
	"Europe/Stockholm":   {"SE", "斯德哥尔摩", "Stockholm"},
	"Europe/Oslo":        {"NO", "奥斯陆", "Oslo"},
	"Europe/Copenhagen":  {"DK", "哥本哈根", "Copenhagen"},
	"Europe/Helsinki":    {"FI", "赫尔辛基", "Helsinki"},
	"Atlantic/Reykjavik": {"IS", "雷克雅未克", "Reykjavik"}, "Iceland": {"IS", "雷克雅未克", "Reykjavik"},
	"Europe/Warsaw": {"PL", "华沙", "Warsaw"}, "Poland": {"PL", "华沙", "Warsaw"},
	"Europe/Prague":     {"CZ", "布拉格", "Prague"},
	"Europe/Bratislava": {"SK", "布拉迪斯拉发", "Bratislava"},
	"Europe/Budapest":   {"HU", "布达佩斯", "Budapest"},
	"Europe/Bucharest":  {"RO", "布加勒斯特", "Bucharest"},
	"Europe/Sofia":      {"BG", "索非亚", "Sofia"},
	"Europe/Zagreb":     {"HR", "萨格勒布", "Zagreb"},
	"Europe/Tallinn":    {"EE", "塔林", "Tallinn"},
	"Europe/Riga":       {"LV", "里加", "Riga"},
	"Europe/Vilnius":    {"LT", "维尔纽斯", "Vilnius"},
	"Europe/Kyiv":       {"UA", "基辅", "Kyiv"}, "Europe/Kiev": {"UA", "基辅", "Kyiv"},
	"Europe/Moscow": {"RU", "莫斯科", "Moscow"}, "W-SU": {"RU", "莫斯科", "Moscow"}, "Asia/Yekaterinburg": {"RU", "叶卡捷琳堡", "Yekaterinburg"},
	"Asia/Novosibirsk": {"RU", "新西伯利亚", "Novosibirsk"}, "Asia/Vladivostok": {"RU", "符拉迪沃斯托克", "Vladivostok"}, "Europe/Samara": {"RU", "萨马拉", "Samara"},
	// Americas
	"America/New_York": {"US", "纽约", "New York"}, "US/Eastern": {"US", "纽约", "New York"}, "EST5EDT": {"US", "纽约", "New York"},
	"America/Detroit": {"US", "底特律", "Detroit"},
	"America/Chicago": {"US", "芝加哥", "Chicago"}, "US/Central": {"US", "芝加哥", "Chicago"}, "CST6CDT": {"US", "芝加哥", "Chicago"},
	"America/Denver": {"US", "丹佛", "Denver"}, "US/Mountain": {"US", "丹佛", "Denver"}, "MST7MDT": {"US", "丹佛", "Denver"},
	"America/Phoenix": {"US", "菲尼克斯", "Phoenix"}, "US/Arizona": {"US", "菲尼克斯", "Phoenix"},
	"America/Los_Angeles": {"US", "洛杉矶", "Los Angeles"}, "US/Pacific": {"US", "洛杉矶", "Los Angeles"}, "PST8PDT": {"US", "洛杉矶", "Los Angeles"},
	"America/Anchorage": {"US", "安克雷奇", "Anchorage"}, "US/Alaska": {"US", "安克雷奇", "Anchorage"},
	"Pacific/Honolulu": {"US", "檀香山", "Honolulu"}, "US/Hawaii": {"US", "檀香山", "Honolulu"},
	"America/Toronto": {"CA", "多伦多", "Toronto"}, "Canada/Eastern": {"CA", "多伦多", "Toronto"},
	"America/Vancouver": {"CA", "温哥华", "Vancouver"}, "Canada/Pacific": {"CA", "温哥华", "Vancouver"},
	"America/Montreal": {"CA", "蒙特利尔", "Montreal"}, "America/Edmonton": {"CA", "埃德蒙顿", "Edmonton"},
	"America/Winnipeg": {"CA", "温尼伯", "Winnipeg"}, "America/Halifax": {"CA", "哈利法克斯", "Halifax"}, "America/Regina": {"CA", "里贾纳", "Regina"},
	"America/Mexico_City": {"MX", "墨西哥城", "Mexico City"}, "America/Monterrey": {"MX", "蒙特雷", "Monterrey"},
	"America/Cancun": {"MX", "坎昆", "Cancún"}, "America/Tijuana": {"MX", "蒂华纳", "Tijuana"},
	"America/Costa_Rica":    {"CR", "圣何塞", "San José"},
	"America/Panama":        {"PA", "巴拿马城", "Panama City"},
	"America/Guatemala":     {"GT", "危地马拉城", "Guatemala City"},
	"America/Santo_Domingo": {"DO", "圣多明各", "Santo Domingo"},
	"America/Puerto_Rico":   {"PR", "圣胡安", "San Juan"},
	"America/Nassau":        {"BS", "拿骚", "Nassau"},
	"America/Jamaica":       {"JM", "金斯敦", "Kingston"}, "Jamaica": {"JM", "金斯敦", "Kingston"},
	"America/Sao_Paulo": {"BR", "圣保罗", "São Paulo"}, "Brazil/East": {"BR", "圣保罗", "São Paulo"},
	"America/Manaus": {"BR", "马瑙斯", "Manaus"}, "America/Fortaleza": {"BR", "福塔莱萨", "Fortaleza"}, "America/Recife": {"BR", "累西腓", "Recife"},
	"America/Argentina/Buenos_Aires": {"AR", "布宜诺斯艾利斯", "Buenos Aires"}, "America/Buenos_Aires": {"AR", "布宜诺斯艾利斯", "Buenos Aires"},
	"America/Argentina/Cordoba": {"AR", "科尔多瓦", "Córdoba"},
	"America/Santiago":          {"CL", "圣地亚哥", "Santiago"}, "Chile/Continental": {"CL", "圣地亚哥", "Santiago"},
	"America/Bogota":     {"CO", "波哥大", "Bogotá"},
	"America/Lima":       {"PE", "利马", "Lima"},
	"America/Caracas":    {"VE", "加拉加斯", "Caracas"},
	"America/Guayaquil":  {"EC", "瓜亚基尔", "Guayaquil"},
	"America/Montevideo": {"UY", "蒙得维的亚", "Montevideo"},
	"America/Asuncion":   {"PY", "亚松森", "Asunción"},
	"America/La_Paz":     {"BO", "拉巴斯", "La Paz"},
	// Oceania
	"Australia/Sydney": {"AU", "悉尼", "Sydney"}, "Australia/NSW": {"AU", "悉尼", "Sydney"}, "Australia/Melbourne": {"AU", "墨尔本", "Melbourne"},
	"Australia/Brisbane": {"AU", "布里斯班", "Brisbane"}, "Australia/Perth": {"AU", "珀斯", "Perth"}, "Australia/Adelaide": {"AU", "阿德莱德", "Adelaide"},
	"Australia/Hobart": {"AU", "霍巴特", "Hobart"}, "Australia/Darwin": {"AU", "达尔文", "Darwin"},
	"Pacific/Auckland": {"NZ", "奥克兰", "Auckland"}, "NZ": {"NZ", "奥克兰", "Auckland"},
	"Pacific/Fiji":         {"FJ", "苏瓦", "Suva"},
	"Pacific/Port_Moresby": {"PG", "莫尔斯比港", "Port Moresby"},
	"Pacific/Guam":         {"GU", "阿加尼亚", "Hagåtña"},
	// Africa
	"Africa/Johannesburg": {"ZA", "约翰内斯堡", "Johannesburg"},
	"Africa/Cairo":        {"EG", "开罗", "Cairo"}, "Egypt": {"EG", "开罗", "Cairo"},
	"Africa/Lagos":         {"NG", "拉各斯", "Lagos"},
	"Africa/Nairobi":       {"KE", "内罗毕", "Nairobi"},
	"Africa/Casablanca":    {"MA", "卡萨布兰卡", "Casablanca"},
	"Africa/Accra":         {"GH", "阿克拉", "Accra"},
	"Africa/Dar_es_Salaam": {"TZ", "达累斯萨拉姆", "Dar es Salaam"},
	"Indian/Mauritius":     {"MU", "路易港", "Port Louis"},
}

// PlaceForTimezone is the provisional location of an IANA zone (ok false:
// unknown zone). directory checks the country against its list.
func PlaceForTimezone(tz string) (Place, bool) {
	if CleanTimezone(tz) == "" {
		return Place{}, false
	}
	p, ok := tzPlaces[tz]
	return p, ok
}

// Schema holds the time zone / locale each node last sent.
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS node_locale_hints(instance_id TEXT PRIMARY KEY,tz TEXT NOT NULL,locale TEXT NOT NULL DEFAULT '',source TEXT NOT NULL,updated INTEGER NOT NULL)`,
}

// Locale hint sources. SourceEnroll (an unconfirmed enrolment) never
// replaces a hint from an authenticated sender.
const (
	SourceEnroll  = "enroll"
	SourceInstall = "install"
	SourceReport  = "report"
	SourceDesktop = "desktop"
)

// HintExec runs one write statement (wrap *sql.DB / *sql.Tx with
// SQLHintExec; the identity connection's Exec fits as a closure).
type HintExec func(query string, args ...any) error

// SQLHintExec adapts *sql.DB / *sql.Tx.
func SQLHintExec(db interface {
	Exec(query string, args ...any) (sql.Result, error)
}) HintExec {
	return func(q string, args ...any) error { _, err := db.Exec(q, args...); return err }
}

// RecordLocaleHint stores the zone (and locale) an instance sent. An
// invalid zone is ignored (nil error); a missing table is not an error
// (centres that have not run the directory migration yet).
func RecordLocaleHint(exec HintExec, instanceID, tz, locale, source string, now int64) error {
	tz = CleanTimezone(tz)
	if tz == "" || instanceID == "" || exec == nil {
		return nil
	}
	locale = CleanLocale(locale)
	q := `INSERT INTO node_locale_hints(instance_id,tz,locale,source,updated) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET tz=excluded.tz,locale=excluded.locale,source=excluded.source,updated=excluded.updated`
	if source == SourceEnroll {
		q = `INSERT INTO node_locale_hints(instance_id,tz,locale,source,updated) VALUES(?,?,?,?,?) ON CONFLICT(instance_id) DO NOTHING`
	}
	err := exec(q, instanceID, tz, locale, source, now)
	if err != nil && isMissingTable(err) {
		return nil
	}
	return err
}

func isMissingTable(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}
