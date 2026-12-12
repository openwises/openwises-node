package identity

// Hub seams (Go cutover round 3): read-only exports the hub composition
// needs from the store's private row helpers. Python counterparts:
// desktop_store.Store.device / Store._live, used by
// instance_https_probe.InstanceHTTPSVerifier._identity.

// DeviceRow returns the raw devices row for deviceID inside the caller's
// connection, or nil when absent (Python Store.device).
func (s *Store) DeviceRow(c *Conn, deviceID string) (*Row, error) {
	return s.device(c, deviceID)
}

// LiveAccount resolves the grant account bound to a device row and a
// verified DPoP proof at now (Python Store._live). PairingError results
// are returned as the second value, mirroring AuthorizeInTransaction.
func (s *Store) LiveAccount(c *Conn, device *Row, proof *Proof, now int64) (*Account, *PairingError, error) {
	return s.live(c, device, proof, now)
}
