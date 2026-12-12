package nodealerts

// LOCATION_HINT (-18 rule 4): a node whose measured latency clearly
// contradicts its city (nodeplace.HintPass; the rules and the data source,
// our own probe points, are documented in nodeplace/hint.go). Admin only: Scan
// raises it only for the administrators' view (ownerID ""), no owner
// alert or mail, never a change of the location and never a block.

import (
	"strings"
)

// KindLocationHint is the alert kind of a location sanity hint.
const KindLocationHint = "location_hint"

// LocationHintText is the plain wording of a hint detail
// ("near:<continent>:<ms>" or "probe:<probe id>:<ms>:<floor ms>"): en, zh.
func LocationHintText(detail string) (en, zh string) {
	p := strings.Split(detail, ":")
	if len(p) == 4 && p[0] == "probe" {
		return "Latency does not fit the city: median " + p[2] + " ms to our probe point " + p[1] + ", but that distance needs at least " + p[3] + " ms. Check the location with the owner; nothing was changed.",
			"延迟与城市不符：到我们的测量点 " + p[1] + " 的中位数 " + p[2] + " 毫秒，而这段距离至少需要 " + p[3] + " 毫秒。请与所有者核对位置；系统未做任何修改。"
	}
	if len(p) == 3 && p[0] == "near" {
		return "Latency does not fit the city: median " + p[2] + " ms from " + p[1] + " vantage points. Check the location with the owner; nothing was changed.",
			"延迟与城市不符：来自 " + p[1] + " 的测量中位数 " + p[2] + " 毫秒。请与所有者核对位置；系统未做任何修改。"
	}
	return "Latency does not fit the city. Check the location with the owner; nothing was changed.", "延迟与城市不符。请与所有者核对位置；系统未做任何修改。"
}
