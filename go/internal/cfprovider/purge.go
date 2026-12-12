package cfprovider

// Purge deletes one allocation's Cloudflare resources for good (a node
// removed from the centre): the CNAME (only when it is exactly the
// proxied CNAME to this tunnel), the IDE hostnames, the tunnel itself,
// then the local state row. It reports what it removed. A missing
// allocation is done (nil); a tunnel already gone on Cloudflare counts
// as removed.
func (p *Provider) Purge(allocation string) ([]string, error) {
	var done []string
	err := p.locked(allocation, func() error {
		value, err := p.read(allocation)
		if err != nil || value == nil {
			return err
		}
		id := strOf(value, "id")
		host := strOf(value, "hostname")
		hosts := []string{}
		if host != "" {
			hosts = append(hosts, host)
		}
		hosts = append(hosts, sortedKeys(legacyHosts(value))...)
		dnsPath := "/zones/" + p.ZoneID + "/dns_records"
		for _, h := range hosts {
			if id == "" {
				break
			}
			records, err := p.call("GET", dnsPath, nil, map[string]string{"name": h}, p.deadline())
			if err != nil {
				return err
			}
			if recID, mine := hostRecordMatches(records, value, h, ""); mine {
				if _, err := p.call("DELETE", dnsPath+"/"+recID, nil, nil, p.deadline()); err != nil {
					return err
				}
				done = append(done, "dns "+h)
			}
		}
		if id != "" {
			if _, err := p.owned(value, p.deadline()); err == nil {
				if err := p.disableIDE(value); err != nil {
					return err
				}
				if _, err := p.call("DELETE", p.path("/"+id+"/connections"), nil, nil, p.deadline()); err != nil {
					return err
				}
				if _, err := p.call("DELETE", p.path("/"+id), nil, nil, p.deadline()); err != nil {
					return err
				}
				done = append(done, "tunnel "+id)
			} else if CodeOf(err) != "provider_resource_changed" {
				return err
			}
		}
		if _, err := p.Store.DB().Exec(`DELETE FROM instance_cloudflare_resources WHERE allocation=?`, allocation); err != nil {
			return err
		}
		done = append(done, "state "+allocation[:12])
		return nil
	})
	return done, err
}
