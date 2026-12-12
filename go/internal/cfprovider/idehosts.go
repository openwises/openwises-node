package cfprovider

import (
	"regexp"
	"sort"
)

// Node cloud IDE hostnames (owner 2026-11-11: every node IDE gets a
// stable https address, no extra steps for users).
//
// Each IDE user of a node has an unguessable route label
// ide-<24 hex> (HMAC of the node's own secret, computed on the node;
// the centre never sees the secret). Its public hostname is the
// first-level name <label>.<zone>: Universal SSL covers exactly one
// level below the zone, so a per-node wildcard (*.<node>.<zone>)
// would need a paid certificate, and Cloudflare custom hostnames are
// not used. Every label therefore gets its own proxied CNAME to the
// node's own tunnel plus an ingress rule sending that hostname to the
// node's relay, which routes ide-<label> hosts to the user's
// code-server by Host header (MODPROXY_IDE_RANDOM_HOSTS=1,
// MODPROXY_IDE_HOST_SUFFIX=<zone>).
//
// State lives in the allocation envelope under "ide_hosts"
// (label -> DNS record id; "" = create intent persisted before the
// remote create). The key is absent while a node has no IDE hosts, so
// the envelope and every request of a node without IDE are unchanged.

// IDEOrigin is the node relay every IDE hostname is sent to.
const IDEOrigin = "http://127.0.0.1:3427"

// MaxIDEHosts bounds the IDE hostnames of one node.
const MaxIDEHosts = 32

const ideKey = "ide_hosts"

var ideLabelRe = regexp.MustCompile(`^ide-[0-9a-f]{24}$`)

// ValidIDELabel reports whether s is an IDE route label.
func ValidIDELabel(s string) bool { return ideLabelRe.MatchString(s) }

func ideState(value map[string]any) map[string]string {
	out := map[string]string{}
	raw, _ := value[ideKey].(map[string]any)
	for k, v := range raw {
		if s, ok := v.(string); ok && ValidIDELabel(k) {
			out[k] = s
		}
	}
	return out
}

func setIDEState(value map[string]any, st map[string]string) {
	if len(st) == 0 {
		delete(value, ideKey)
		return
	}
	m := map[string]any{}
	for k, v := range st {
		m[k] = v
	}
	value[ideKey] = m
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ingress is the tunnel configuration: the node hostname to its web
// origin, each IDE hostname to the relay, everything else 404. With no
// IDE labels it is exactly the original two-rule configuration.
func (p *Provider) ingress(hostname, origin string, labels []string) map[string]any {
	rules := []any{map[string]any{"hostname": hostname, "service": origin}}
	for _, label := range labels {
		rules = append(rules, map[string]any{"hostname": label + "." + p.Zone, "service": IDEOrigin})
	}
	rules = append(rules, map[string]any{"service": "http_status:404"})
	return map[string]any{"config": map[string]any{"ingress": rules}}
}

// ideRecordMatches reports whether records is exactly one proxied
// CNAME named fqdn pointing at this allocation's tunnel (and, when id
// is set, with that record id).
func ideRecordMatches(records any, value map[string]any, fqdn, id string) (string, bool) {
	arr, ok := records.([]any)
	if !ok || len(arr) != 1 {
		return "", false
	}
	rec, ok := arr[0].(map[string]any)
	if !ok {
		return "", false
	}
	recID := strOf(rec, "id")
	if !dnsIDRe.MatchString(recID) || (id != "" && recID != id) ||
		rec["type"] != "CNAME" || rec["name"] != fqdn ||
		rec["content"] != strOf(value, "id")+".cfargotunnel.com" || rec["proxied"] != true {
		return "", false
	}
	return recID, true
}

// SyncIDEHosts converges one ready allocation to exactly the given IDE
// labels: the ingress first (so a new hostname works as soon as its
// record exists), then removed hostnames' records, then new records.
// Intent is persisted before each create; an existing name is adopted
// only when the one record found is exactly a proxied CNAME to this
// allocation's own tunnel (e.g. a create whose answer was lost). A
// label whose name is taken by a foreign record is skipped and
// reported (provider_dns_conflict) after the others converged.
func (p *Provider) SyncIDEHosts(allocation string, labels []string) error {
	if len(labels) > MaxIDEHosts {
		return providerError("invalid_provider_context")
	}
	want := map[string]bool{}
	for _, l := range labels {
		if !ValidIDELabel(l) || want[l] {
			return providerError("invalid_provider_context")
		}
		want[l] = true
	}
	return p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil {
			return err
		}
		if value == nil || strOf(value, "phase") != "ready" {
			return providerError("tunnel_not_ready")
		}
		if _, err := p.owned(value, p.deadline()); err != nil {
			return err
		}
		st := ideState(value)
		if _, err := p.call("PUT", p.path("/"+strOf(value, "id")+"/configurations"),
			p.stateIngress(value, strOf(value, "hostname"), sortedKeys(want)), nil, p.deadline()); err != nil {
			return err
		}
		dnsPath := "/zones/" + p.ZoneID + "/dns_records"
		for _, label := range sortedKeys(st) {
			if want[label] {
				continue
			}
			if err := p.removeIDERecord(value, label, st[label]); err != nil {
				return err
			}
			delete(st, label)
			setIDEState(value, st)
			if err := p.save(value); err != nil {
				return err
			}
		}
		var conflict error
		for _, label := range sortedKeys(want) {
			if st[label] != "" {
				continue
			}
			fqdn := label + "." + p.Zone
			records, err := p.call("GET", dnsPath, nil, map[string]string{"name": fqdn}, p.deadline())
			if err != nil {
				return err
			}
			arr, ok := records.([]any)
			if !ok {
				return providerError("")
			}
			if len(arr) != 0 {
				// Exactly our CNAME to this allocation's own tunnel (a
				// create whose answer was lost, or state restored from
				// an older envelope) is adopted; anything else is foreign.
				if recID, mine := ideRecordMatches(records, value, fqdn, ""); mine {
					st[label] = recID
					setIDEState(value, st)
					if err := p.save(value); err != nil {
						return err
					}
					continue
				}
				conflict = providerError("provider_dns_conflict")
				continue
			}
			st[label] = ""
			setIDEState(value, st)
			if err := p.save(value); err != nil {
				return err
			}
			recRaw, err := p.call("POST", dnsPath, map[string]any{
				"type": "CNAME", "name": fqdn,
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
			st[label] = strOf(record, "id")
			setIDEState(value, st)
			if err := p.save(value); err != nil {
				return err
			}
		}
		return conflict
	})
}

// removeIDERecord deletes the label's record when it is still exactly
// ours; a record that is gone or no longer ours is left alone.
func (p *Provider) removeIDERecord(value map[string]any, label, id string) error {
	fqdn := label + "." + p.Zone
	dnsPath := "/zones/" + p.ZoneID + "/dns_records"
	records, err := p.call("GET", dnsPath, nil, map[string]string{"name": fqdn}, p.deadline())
	if err != nil {
		return err
	}
	recID, mine := ideRecordMatches(records, value, fqdn, id)
	if !mine {
		return nil
	}
	_, err = p.call("DELETE", dnsPath+"/"+recID, nil, nil, p.deadline())
	return err
}

// IDEHosts returns the labels whose records exist (tests, admin).
func (p *Provider) IDEHosts(allocation string) ([]string, error) {
	var out []string
	err := p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil || value == nil {
			return err
		}
		for _, label := range sortedKeys(ideState(value)) {
			if ideState(value)[label] != "" {
				out = append(out, label)
			}
		}
		return nil
	})
	return out, err
}

// disableIDE removes every IDE record of a disabled allocation
// (withdraw / revoke); the node reports its hosts again after the
// tunnel is ready again.
func (p *Provider) disableIDE(value map[string]any) error {
	st := ideState(value)
	for _, label := range sortedKeys(st) {
		if err := p.removeIDERecord(value, label, st[label]); err != nil {
			return err
		}
		delete(st, label)
		setIDEState(value, st)
		if err := p.save(value); err != nil {
			return err
		}
	}
	return nil
}
