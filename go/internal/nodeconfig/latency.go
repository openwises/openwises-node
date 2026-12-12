package nodeconfig

// latency.go — node round trips to our own fixed probe points (-18,
// 2026-11-28; nodeplace/latency.go; node side:
// docs/node-latency-probe-spec.md). Only for a node that declares the
// capability "latency_probe":
//
//	request  {…,"caps":[…,"latency_probe"]
//	          [,"latency":[{"probe":"c-de-1","median_ms":38,"samples":5},…]]}
//	reply    {…,"latency_probes":[{"id":"c-de-1","host":"openwises.com","port":443},…],
//	          "accepts":[…,"latency_probe"]}
//
// The agent sends "latency" only after a reply listed latency_probe in
// "accepts" (older centres check the request keys exactly), and measures
// exactly the probe points of the last "latency_probes". Validation is
// strict (nodeplace.ParseLatency): a malformed or oversized report is
// dropped, never allowed to stop the exchange. A report without the cap
// is ignored. node_latency keeps the latest median per node and probe
// point; the data is only a location SUGGESTION for the owner and an
// admin hint, never a location change and never derived from an IP.

import "openwises/platform/internal/nodeplace"

// CapLatencyProbe is the capability of a node agent that measures the
// round trips to the centre's probe points.
const CapLatencyProbe = "latency_probe"

// latencyProbes is the reply value "latency_probes".
func latencyProbes() []any {
	out := []any{}
	for _, p := range nodeplace.Probes() {
		out = append(out, map[string]any{"id": p.ID, "host": p.Host, "port": p.Port})
	}
	return out
}

// recordLatency stores the node's report (only with the cap).
func recordLatency(c ChannelConn, req *Request, now int64) error {
	if !hasCap(req.Caps, CapLatencyProbe) || len(req.Latency) == 0 {
		return nil
	}
	for _, r := range req.Latency {
		if _, err := c.Exec(`INSERT INTO node_latency(instance_id,probe_id,median_ms,samples,updated) VALUES(?,?,?,?,?)
ON CONFLICT(instance_id,probe_id) DO UPDATE SET median_ms=excluded.median_ms,samples=excluded.samples,updated=excluded.updated`,
			req.InstanceID, r.ProbeID, r.MedianMs, r.Samples, now); err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		// "proxied" (1.0.21): kept beside the row; a later direct report
		// clears it.
		q, args := `DELETE FROM node_latency_proxied WHERE instance_id=? AND probe_id=?`, []any{req.InstanceID, r.ProbeID}
		if r.Proxied {
			q, args = `INSERT INTO node_latency_proxied(instance_id,probe_id,updated) VALUES(?,?,?)
ON CONFLICT(instance_id,probe_id) DO UPDATE SET updated=excluded.updated`, []any{req.InstanceID, r.ProbeID, now}
		}
		if _, err := c.Exec(q, args...); err != nil && !missingTable(err) {
			return err
		}
	}
	return nil
}
