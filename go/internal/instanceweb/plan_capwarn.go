package instanceweb

import "strconv"

// planCostCapFloorUSD is the smallest monthly cost cap the plan editor
// accepts without a warning. One normal Claude Code session costs about
// $1, so a cap near the seat price runs out on the first chat
// (2026-11-14: the $1 test seat was cut off by a $1 cap).
const planCostCapFloorUSD = 10.0

// lowCostCap reports whether a plan's cost cap is set but under the floor.
// An empty cap means "no plan cap" and never warns.
func lowCostCap(v any) bool {
	var f float64
	switch x := v.(type) {
	case nil:
		return false
	case float64:
		f = x
	case float32:
		f = float64(x)
	case int64:
		f = float64(x)
	case int:
		f = float64(x)
	case string:
		p, err := strconv.ParseFloat(x, 64)
		if err != nil {
			return false
		}
		f = p
	case []byte:
		p, err := strconv.ParseFloat(string(x), 64)
		if err != nil {
			return false
		}
		f = p
	default:
		return false
	}
	return f > 0 && f < planCostCapFloorUSD
}
