package hub

import "openwises/platform/internal/identity"

// PromotionAuthorityCurrent is stricter than Visible's compatibility for
// manually published nodes without a network-report policy. New promotion
// authority always needs a current registered credential, consent and a
// successfully published current report. It never issues or mutates authority.
func (r *NetworkReports) PromotionAuthorityCurrent(instance, owner string) bool {
	if r == nil || r.Service == nil || instance == "" || owner == "" {
		return false
	}
	allowed := false
	err := r.Service.Store().WithConn(func(c *identity.Conn) error {
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, instance)
		if err != nil || row == nil {
			return err
		}
		now := r.A.Now()
		age := now - row.Int("seen_at")
		if row.Str("owner_id") != owner || row.Str("queue_state") != "ready" || row.Int("sequence") != row.Int("published_sequence") || row.Str("digest") == "" || row.Str("published_digest") != row.Str("digest") || age < 0 || age > FreshnessWindow {
			return nil
		}
		allowed, err = r.currentQueueAuthority(c, row, now)
		return err
	})
	return err == nil && allowed
}
