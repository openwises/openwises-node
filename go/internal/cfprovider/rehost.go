package cfprovider

// Node hostname move (owner 2026-11-13: node hostnames start with ows).
// Rehost gives a ready allocation its ows<hex> name on the same tunnel:
// a second proxied CNAME, ingress for both names, then the state's current
// hostname becomes the new name and the old one is kept as a legacy name
// (still routed to the node, which redirects browsers to the new name).
// RetireLegacyHostname later removes the old name's record and rule.
// Each step persists its intent first and adopts only records that are
// exactly ours, like SyncIDEHosts, so a retry after any failure converges.

import (
	"openwises/platform/internal/connectivity"
)

const (
	legacyKey      = "legacy_hostnames"
	rehostToKey    = "rehost_to"
	rehostDNSIDKey = "rehost_dns_id"
)

func legacyHosts(value map[string]any) map[string]string {
	out := map[string]string{}
	raw, _ := value[legacyKey].(map[string]any)
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func setLegacyHosts(value map[string]any, st map[string]string) {
	if len(st) == 0 {
		delete(value, legacyKey)
		return
	}
	m := map[string]any{}
	for k, v := range st {
		m[k] = v
	}
	value[legacyKey] = m
}

// stateIngress is the tunnel configuration for the allocation's current
// state: the current hostname, its legacy names, the IDE hosts, then 404.
func (p *Provider) stateIngress(value map[string]any, hostname string, labels []string) map[string]any {
	rules := []any{map[string]any{"hostname": hostname, "service": strOf(value, "origin")}}
	for _, h := range sortedKeys(legacyHosts(value)) {
		rules = append(rules, map[string]any{"hostname": h, "service": strOf(value, "origin")})
	}
	for _, label := range labels {
		rules = append(rules, map[string]any{"hostname": label + "." + p.Zone, "service": IDEOrigin})
	}
	rules = append(rules, map[string]any{"service": "http_status:404"})
	return map[string]any{"config": map[string]any{"ingress": rules}}
}

// hostRecordMatches is ideRecordMatches for a full hostname.
func hostRecordMatches(records any, value map[string]any, fqdn, id string) (string, bool) {
	return ideRecordMatches(records, value, fqdn, id)
}

// Rehost moves a ready allocation from its n<cc><hex> name to newHostname
// (its own ows<hex> name). Done (nil) when the state already has it.
func (p *Provider) Rehost(allocation, newHostname string) error {
	if !connectivity.ValidHostname(newHostname, p.Zone) {
		return providerError("invalid_provider_context")
	}
	return p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil {
			return err
		}
		if value == nil || strOf(value, "phase") != "ready" {
			return providerError("tunnel_not_ready")
		}
		current := strOf(value, "hostname")
		if current == newHostname {
			return nil
		}
		if !connectivity.HostnameMove(current, newHostname, p.Zone) {
			return providerError("invalid_provider_context")
		}
		if to := strOf(value, rehostToKey); to != "" && to != newHostname {
			return providerError("invalid_provider_context")
		}
		if _, err := p.owned(value, p.deadline()); err != nil {
			return err
		}
		dnsPath := "/zones/" + p.ZoneID + "/dns_records"
		// 1. the new name's record (intent first; our own lost create is adopted)
		value[rehostToKey] = newHostname
		if err := p.save(value); err != nil {
			return err
		}
		records, err := p.call("GET", dnsPath, nil, map[string]string{"name": newHostname}, p.deadline())
		if err != nil {
			return err
		}
		arr, ok := records.([]any)
		if !ok {
			return providerError("")
		}
		newID := ""
		if len(arr) != 0 {
			id, mine := hostRecordMatches(records, value, newHostname, "")
			if !mine {
				return providerError("provider_dns_conflict")
			}
			newID = id
		} else {
			recRaw, err := p.call("POST", dnsPath, map[string]any{
				"type": "CNAME", "name": newHostname,
				"content": strOf(value, "id") + ".cfargotunnel.com",
				"proxied": true, "ttl": int64(1),
			}, nil, p.deadline())
			if err != nil {
				return err
			}
			record, _ := recRaw.(map[string]any)
			if !dnsIDRe.MatchString(strOf(record, "id")) {
				return providerError("ambiguous_dns_create")
			}
			newID = strOf(record, "id")
		}
		value[rehostDNSIDKey] = newID
		if err := p.save(value); err != nil {
			return err
		}
		// 2. both names routed to the node (old one as a legacy name)
		legacy := legacyHosts(value)
		legacy[current] = strOf(value, "dns_id")
		setLegacyHosts(value, legacy)
		if _, err := p.call("PUT", p.path("/"+strOf(value, "id")+"/configurations"),
			p.stateIngress(value, newHostname, sortedKeys(ideState(value))), nil, p.deadline()); err != nil {
			return err // the legacy entry is saved only with the swap below
		}
		// 3. the new name becomes current
		value["hostname"] = newHostname
		value["dns_id"] = newID
		delete(value, rehostToKey)
		delete(value, rehostDNSIDKey)
		return p.save(value)
	})
}

// RetireLegacyHostname removes a legacy name: its ingress rule first, then
// its record when that is still exactly ours.
func (p *Provider) RetireLegacyHostname(allocation, hostname string) error {
	return p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil {
			return err
		}
		if value == nil || strOf(value, "phase") != "ready" {
			return providerError("tunnel_not_ready")
		}
		legacy := legacyHosts(value)
		id, ok := legacy[hostname]
		if !ok {
			return nil
		}
		if _, err := p.owned(value, p.deadline()); err != nil {
			return err
		}
		delete(legacy, hostname)
		setLegacyHosts(value, legacy)
		if _, err := p.call("PUT", p.path("/"+strOf(value, "id")+"/configurations"),
			p.stateIngress(value, strOf(value, "hostname"), sortedKeys(ideState(value))), nil, p.deadline()); err != nil {
			return err
		}
		dnsPath := "/zones/" + p.ZoneID + "/dns_records"
		records, err := p.call("GET", dnsPath, nil, map[string]string{"name": hostname}, p.deadline())
		if err != nil {
			return err
		}
		if recID, mine := hostRecordMatches(records, value, hostname, id); mine {
			if _, err := p.call("DELETE", dnsPath+"/"+recID, nil, nil, p.deadline()); err != nil {
				return err
			}
		}
		return p.save(value)
	})
}

// LegacyHostnames lists an allocation's legacy names (tests, admin).
func (p *Provider) LegacyHostnames(allocation string) ([]string, error) {
	var out []string
	err := p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil || value == nil {
			return err
		}
		out = sortedKeys(legacyHosts(value))
		return nil
	})
	return out, err
}
