// addressing.go is a behavior-equivalent Go port of
// platform/app/openwises_connectivity/addressing.py (110 lines).
//
// CPython's ipaddress semantics are NOT reproduced by Go's net/netip
// (different IsGlobalUnicast/IsPrivate tables and a different IPv6
// canonical form), so the literal parser, the Python-exact canonical
// formatter and the prefix tables are hand-rolled here and pinned by the
// addressing golden fixture (~130 boundary probes generated from the real
// Python implementation).
package connectivity

import (
	"fmt"
	"sort"
	"strings"
)

// AddressClassification mirrors addressing.AddressClassification.
type AddressClassification struct {
	Family          int // 0 = invalid, 4, 6
	Canonical       string
	Kind            string
	GlobalCandidate bool
	Reasons         []string
}

func invalidClassification() AddressClassification {
	return AddressClassification{Family: 0, Canonical: "", Kind: "invalid",
		GlobalCandidate: false, Reasons: []string{"bare_literal_required"}}
}

// ClassifyAddress ports addressing.classify_address. Non-string values,
// empty strings, strings with surrounding whitespace, zone IDs and any
// unparsable literal are invalid; only bare literals are classified.
func ClassifyAddress(value any) AddressClassification {
	s, ok := value.(string)
	if !ok || s == "" || s != strings.TrimSpace(s) || strings.Contains(s, "%") {
		return invalidClassification()
	}
	family, canonical, groups, ok := parseIPLiteral(s)
	if !ok {
		return invalidClassification()
	}
	kind := classifyKind(family, canonical, groups)
	if kind == "public_candidate" {
		return AddressClassification{Family: family, Canonical: canonical, Kind: kind,
			GlobalCandidate: true, Reasons: []string{"external_validation_required"}}
	}
	return AddressClassification{Family: family, Canonical: canonical, Kind: kind,
		GlobalCandidate: false, Reasons: []string{kind}}
}

// parseIPLiteral parses a bare IPv4 or IPv6 literal the way CPython's
// ipaddress.ip_address does (strict: no leading zeros in IPv4 octets, no
// zones, no brackets, no CIDR). It returns the family and the Python
// str() canonical form.
func parseIPLiteral(s string) (int, string, [8]uint16, bool) {
	if v4, ok := parseIPv4Strict(s); ok {
		return 4, v4, [8]uint16{}, true
	}
	if v6, g, ok := parseIPv6Strict(s); ok {
		var groups [8]uint16
		copy(groups[:], g)
		return 6, v6, groups, true
	}
	return 0, "", [8]uint16{}, false
}

func parseIPv4Strict(s string) (string, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return "", false
	}
	var bytes [4]int
	for i, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return "", false
		}
		if len(p) > 1 && p[0] == '0' {
			return "", false
		}
		n := 0
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return "", false
			}
			n = n*10 + int(p[j]-'0')
		}
		if n > 255 {
			return "", false
		}
		bytes[i] = n
	}
	return fmt.Sprintf("%d.%d.%d.%d", bytes[0], bytes[1], bytes[2], bytes[3]), true
}

func parseHexGroup(s string) (uint16, bool) {
	if len(s) == 0 || len(s) > 4 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		n = n*16 + d
	}
	return uint16(n), true
}

// parseIPv6Strict parses an IPv6 literal (with optional embedded IPv4 in
// the last 32 bits) and returns the Python str() canonical form.
func parseIPv6Strict(s string) (string, []uint16, bool) {
	// Embedded IPv4 tail: the part after the last ':' may be dotted-quad,
	// expanding to the final two groups.
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
		if tail := s[idx+1:]; strings.Contains(tail, ".") {
			v4, ok := parseIPv4Strict(tail)
			if !ok {
				return "", nil, false
			}
			head := s[:idx]
			g, ok := parseIPv6Groups(head, true)
			if !ok {
				return "", nil, false
			}
			parts := strings.Split(v4, ".")
			var b [4]int
			for i, p := range parts {
				n := 0
				for j := 0; j < len(p); j++ {
					n = n*10 + int(p[j]-'0')
				}
				b[i] = n
			}
			g = append(g, uint16(b[0]<<8|b[1]), uint16(b[2]<<8|b[3]))
			// The head parse expands '::' against a 6-group budget, so
			// a valid tail always lands on exactly 8 groups.
			if len(g) != 8 {
				return "", nil, false
			}
			return formatIPv6(g), g, true
		}
	}
	g, ok := parseIPv6Groups(s, false)
	if !ok {
		return "", nil, false
	}
	if !strings.Contains(s, "::") && len(g) != 8 {
		return "", nil, false
	}
	return formatIPv6(g), g, true
}

// parseIPv6Groups parses colon-separated hex groups, expanding '::' to
// the zero groups it stands for. When allowTrailing is set the input is a
// head awaiting two more groups (embedded IPv4); the returned slice is the
// head groups with '::' already expanded against an 8-group total minus
// the pending tail groups. The caller enforces the final count.
func parseIPv6Groups(s string, allowTrailing bool) ([]uint16, bool) {
	if strings.Count(s, "::") > 1 {
		return nil, false
	}
	if strings.Contains(s, "::") {
		parts := strings.SplitN(s, "::", 2)
		var left, right []uint16
		if parts[0] != "" {
			for _, g := range strings.Split(parts[0], ":") {
				v, ok := parseHexGroup(g)
				if !ok {
					return nil, false
				}
				left = append(left, v)
			}
		}
		if parts[1] != "" {
			for _, g := range strings.Split(parts[1], ":") {
				v, ok := parseHexGroup(g)
				if !ok {
					return nil, false
				}
				right = append(right, v)
			}
		}
		total := 8
		if allowTrailing {
			total = 6 // two groups are reserved for the IPv4 tail
		}
		missing := total - len(left) - len(right)
		if missing < 1 {
			return nil, false
		}
		out := append([]uint16{}, left...)
		for i := 0; i < missing; i++ {
			out = append(out, 0)
		}
		out = append(out, right...)
		return out, true
	}
	if s == "" {
		return nil, false
	}
	var out []uint16
	for _, g := range strings.Split(s, ":") {
		v, ok := parseHexGroup(g)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// formatIPv6 renders 8 groups the way Python's str(IPv6Address) does:
// the longest run of zero groups of length >= 2 is compressed to '::'
// (first run wins ties); groups are bare lowercase hex, except the
// IPv4-mapped range, which renders a dotted-quad tail (see above).
func formatIPv6(groups []uint16) string {
	// CPython renders IPv4-mapped addresses (::ffff:0:0/96) with a
	// dotted-quad tail, not hex groups: ::ffff:8.8.8.8, never
	// ::ffff:808:808.
	if len(groups) == 8 && groups[0] == 0 && groups[1] == 0 && groups[2] == 0 &&
		groups[3] == 0 && groups[4] == 0 && groups[5] == 0xffff {
		return fmt.Sprintf("::ffff:%d.%d.%d.%d",
			groups[6]>>8, groups[6]&0xff, groups[7]>>8, groups[7]&0xff)
	}
	bestStart, bestLen := -1, 0
	curStart, curLen := -1, 0
	for i, g := range groups {
		if g == 0 {
			if curStart < 0 {
				curStart, curLen = i, 1
			} else {
				curLen++
			}
			if curLen > bestLen {
				bestStart, bestLen = curStart, curLen
			}
		} else {
			curStart, curLen = -1, 0
		}
	}
	if bestLen < 2 {
		parts := make([]string, 8)
		for i, g := range groups {
			parts[i] = fmt.Sprintf("%x", g)
		}
		return strings.Join(parts, ":")
	}
	var b strings.Builder
	for i := 0; i < 8; {
		if i == bestStart {
			if i == 0 {
				b.WriteString("::")
			} else {
				b.WriteString(":")
				b.WriteString(":")
			}
			i += bestLen
			if i >= 8 {
				break
			}
			continue
		}
		if b.Len() > 0 && !strings.HasSuffix(b.String(), ":") {
			b.WriteString(":")
		}
		fmt.Fprintf(&b, "%x", groups[i])
		i++
	}
	out := b.String()
	if out == "" {
		return "::"
	}
	return out
}

func ipv4Bytes(canonical string) [4]int {
	var b [4]int
	parts := strings.Split(canonical, ".")
	for i, p := range parts {
		n := 0
		for j := 0; j < len(p); j++ {
			n = n*10 + int(p[j]-'0')
		}
		b[i] = n
	}
	return b
}

func classifyKind(family int, canonical string, groups [8]uint16) string {
	if family == 4 {
		b := ipv4Bytes(canonical)
		switch {
		case b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0:
			return "unspecified"
		case b[0] == 127:
			return "loopback"
		case b[0] >= 224 && b[0] <= 239:
			return "multicast"
		case b[0] == 169 && b[1] == 254:
			return "link_local"
		case b[0] == 100 && b[1] >= 64 && b[1] <= 127:
			return "shared_cgnat"
		case b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
			(b[0] == 192 && b[1] == 168):
			return "private"
		case ipv4NonGlobal(b):
			return "non_public"
		default:
			return "public_candidate"
		}
	}
	// The groups come from the input parse, never from re-parsing
	// the canonical form: a mapped canonical (::ffff:8.8.8.8) would
	// fail the hex-group re-parse.
	g := groups
	zero := true
	for _, v := range g {
		if v != 0 {
			zero = false
		}
	}
	switch {
	case zero:
		return "unspecified"
	case g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 &&
		g[5] == 0 && g[6] == 0 && g[7] == 1:
		return "loopback"
	case g[0]&0xff00 == 0xff00:
		return "multicast"
	case g[0]&0xffc0 == 0xfe80:
		return "link_local"
	case ipv6Transition(g):
		return "transition"
	case g[0]&0xfe00 == 0xfc00:
		return "unique_local"
	case ipv6NonGlobal(g) || ipv6Reserved(g):
		return "non_public"
	default:
		return "public_candidate"
	}
}

// ipv4NonGlobal lists the CPython _private_networks members that are not
// already handled above (plus the reserved 240/4 range).
func ipv4NonGlobal(b [4]int) bool {
	switch {
	case b[0] == 0: // 0.0.0.0/8 (0.0.0.0 itself is unspecified, above)
		return true
	// 192.0.0.0/24 is private except 192.0.0.9/.10 (measured on the
	// fixture interpreter; older CPython tables listed only /29).
	case b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3] != 9 && b[3] != 10:
		return true
	case b[0] == 192 && b[1] == 0 && b[2] == 2: // 192.0.2.0/24
		return true
	case b[0] == 198 && b[1] >= 18 && b[1] <= 19: // 198.18.0.0/15
		return true
	case b[0] == 198 && b[1] == 51 && b[2] == 100: // 198.51.100.0/24
		return true
	case b[0] == 203 && b[1] == 0 && b[2] == 113: // 203.0.113.0/24
		return true
	case b[0] >= 240: // 240.0.0.0/4 (reserved)
		return true
	case b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255:
		return true
	default:
		return false
	}
}

// ipv6Transition lists the transition prefixes checked before
// unique_local: ::/96, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48,
// 2001::/32 (Teredo), 2002::/16 (6to4).
func ipv6Transition(g [8]uint16) bool {
	// ::/96: first six groups zero.
	if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 {
		return true
	}
	// ::ffff:0:0/96: groups 0-4 zero, group 5 == 0xffff.
	if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0xffff {
		return true
	}
	// 64:ff9b::/96: 0064:ff9b:0:0:0:0.
	if g[0] == 0x0064 && g[1] == 0xff9b && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 {
		return true
	}
	// 64:ff9b:1::/48: 0064:ff9b:0001.
	if g[0] == 0x0064 && g[1] == 0xff9b && g[2] == 0x0001 {
		return true
	}
	// 2001::/32.
	if g[0] == 0x2001 && g[1] == 0x0000 {
		return true
	}
	// 2002::/16.
	if g[0] == 0x2002 {
		return true
	}
	return false
}

// ipv6NonGlobal lists the remaining CPython non-global IPv6 prefixes:
// 100::/64 (discard), 2001::/23 remainder, 2001:2::/48 (benchmarking),
// 2001:db8::/32 (documentation), 2001:10::/28 (ORCHIDv1),
// 2001:20::/28 (ORCHIDv2), 3fff::/20 (documentation).
// ipv6NonGlobal ports CPython's _private_networks for IPv6, minus the
// kinds classified earlier (loopback, multicast, link-local, transition,
// unique-local). The 2001::/23 entry carries six exceptions.
// (Groups are 16-bit: ::/8 covers first group < 0x0100, not a "64" byte.)
func ipv6NonGlobal(g [8]uint16) bool {
	if g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0 { // 100::/64
		return true
	}
	if g[0] == 0x2001 && g[1] <= 0x01ff { // 2001::/23
		if ipv6PrivateException(g) {
			return false
		}
		return true
	}
	if g[0] == 0x2001 && g[1] == 0x0db8 { // 2001:db8::/32
		return true
	}
	if g[0] == 0x3fff && g[1]&0xf000 == 0 { // 3fff::/20
		return true
	}
	return false
}

// ipv6PrivateException ports _private_networks_exceptions.
func ipv6PrivateException(g [8]uint16) bool {
	if g[0] != 0x2001 {
		return false
	}
	switch {
	case g[1] == 0x0001 && g[2] == 0 && g[3] == 0 && g[4] == 0 &&
		g[5] == 0 && g[6] == 0 && (g[7] == 0x0001 || g[7] == 0x0002):
		return true // 2001:1::1/128, 2001:1::2/128
	case g[1] == 0x0003: // 2001:3::/32
		return true
	case g[1] == 0x0004 && g[2] == 0x0112: // 2001:4:112::/48
		return true
	case g[1] >= 0x0020 && g[1] <= 0x002f: // 2001:20::/28
		return true
	case g[1] >= 0x0030 && g[1] <= 0x003f: // 2001:30::/28
		return true
	}
	return false
}

// ipv6Reserved ports CPython's _reserved_networks for IPv6, expressed
// in first-group ranges (prefixes shorter than 16 bits merge: ::/8 +
// 100::/8 + 200::/7 + 400::/6 + 800::/5 + 1000::/4 collapse to < 0x2000).
func ipv6Reserved(g [8]uint16) bool {
	switch {
	case g[0] < 0x2000:
		return true
	case g[0] >= 0x4000 && g[0] < 0xf000: // 4000::/3..e000::/4
		return true
	case g[0] >= 0xf000 && g[0] < 0xfc00: // f000::/5 + f800::/6
		return true
	case g[0] >= 0xfe00 && g[0] < 0xfe80: // fe00::/9
		return true
	}
	return false
}

// NetworkCandidate is one public candidate: family + canonical literal.
// Python's assessment carries AddressClassification objects; the Go
// assessment carries this pair (the registry needs families for its
// (-family, canonical) sort and fingerprint).
type NetworkCandidate struct {
	Family    int
	Canonical string
}

// NetworkAssessment mirrors addressing.NetworkAssessment.
type NetworkAssessment struct {
	PublicCandidates []NetworkCandidate
	WANKind          string
	CGNATEvidence    bool
	Reasons          []string
}

// AssessNetwork ports addressing.assess_network. local must be a list of
// strings (a bare string is a TypeError in Python and an error here);
// observedEgress and routerWAN are nil or a single string each.
func AssessNetwork(local any, observedEgress, routerWAN *string) (NetworkAssessment, error) {
	locals, ok := local.([]string)
	if !ok {
		return NetworkAssessment{}, fmt.Errorf("local addresses must be a list of strings")
	}
	var egress, wan *AddressClassification
	if observedEgress != nil {
		c := ClassifyAddress(*observedEgress)
		egress = &c
	}
	if routerWAN != nil {
		c := ClassifyAddress(*routerWAN)
		wan = &c
	}
	localClasses := make([]AddressClassification, len(locals))
	for i, s := range locals {
		localClasses[i] = ClassifyAddress(s)
	}
	seen := map[string]bool{}
	var candidates []NetworkCandidate
	families := map[int]bool{}
	addCandidate := func(c AddressClassification) {
		if c.GlobalCandidate && !seen[c.Canonical] {
			seen[c.Canonical] = true
			candidates = append(candidates, NetworkCandidate{Family: c.Family, Canonical: c.Canonical})
			families[c.Family] = true
		}
	}
	for _, c := range localClasses {
		addCandidate(c)
	}
	if wan != nil {
		addCandidate(*wan)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Canonical < candidates[j].Canonical
	})
	reasons := []string{"external_validation_required", "https_validation_required"}
	if families[6] {
		reasons = append(reasons, "ipv6_inbound_firewall_validation_required")
	}
	if families[4] {
		reasons = append(reasons, "ipv4_inbound_routing_validation_required")
	}
	wanKind := "unknown"
	cgnat := false
	if wan != nil {
		wanKind = wan.Kind
		switch {
		case wan.Kind == "shared_cgnat":
			cgnat = true
			reasons = append(reasons, "router_wan_shared_range")
		case wan.Kind == "private":
			reasons = append(reasons, "upstream_nat_possible")
		}
	}
	if egress != nil {
		switch {
		case !egress.GlobalCandidate:
			reasons = append(reasons, "egress_observation_unusable")
		case !families[egress.Family]:
			reasons = append(reasons, "egress_only_not_inbound_candidate")
		case wan != nil && wan.GlobalCandidate && wan.Family == egress.Family && wan.Canonical != egress.Canonical:
			reasons = append(reasons, "wan_egress_mismatch")
		}
	}
	invalid := false
	for _, c := range localClasses {
		if c.Kind == "invalid" {
			invalid = true
		}
	}
	if wan != nil && wan.Kind == "invalid" {
		invalid = true
	}
	if invalid {
		reasons = append(reasons, "invalid_input_present")
	}
	if len(candidates) == 0 {
		reasons = append(reasons, "no_public_candidate")
	}
	return NetworkAssessment{PublicCandidates: candidates, WANKind: wanKind,
		CGNATEvidence: cgnat, Reasons: reasons}, nil
}

// PublicReport ports NetworkAssessment.public_report: family list and
// reasons only, never addresses.
func (a NetworkAssessment) PublicReport() map[string]any {
	famSet := map[int]bool{}
	for _, c := range a.PublicCandidates {
		famSet[c.Family] = true
	}
	fams := []int{}
	for f := range famSet {
		fams = append(fams, f)
	}
	sort.Ints(fams)
	return map[string]any{
		"candidate_families":           fams,
		"requires_external_validation": true,
		"reasons":                      a.Reasons,
	}
}
