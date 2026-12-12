package ide

// Node hostname move (n<cc><hex> -> ows<hex>, owner 2026-11-13). The
// service, provision and extensions job configurations carry the node's
// public origin (portal_origin, gateway_public_url). They are
// content-addressed, so after a move the instance writes an equal
// configuration with the new origin next to the old one (the same writer
// the installer uses) and runs the job with that one; the old file stays
// for rollback.

import (
	"os"
	"path/filepath"
)

// CarryServiceJobOrigin returns the service job configuration to use:
// path itself, or a new configuration whose origins went through move.
func CarryServiceJobOrigin(path string, move func(string) string) (string, error) {
	c, err := readServiceJobConfiguration(path, os.Geteuid())
	if err != nil {
		return path, err
	}
	n := c
	n.GatewayPublicURL, n.PortalOrigin = move(c.GatewayPublicURL), move(c.PortalOrigin)
	if n == c {
		return path, nil
	}
	return WriteServiceJobConfiguration(filepath.Dir(path), n)
}

// CarryProvisionJobOrigin is CarryServiceJobOrigin for the provision job.
func CarryProvisionJobOrigin(path string, move func(string) string) (string, error) {
	c, err := readProvisionJobConfiguration(path, os.Geteuid())
	if err != nil {
		return path, err
	}
	n := c
	n.GatewayPublicURL, n.PortalOrigin = move(c.GatewayPublicURL), move(c.PortalOrigin)
	if n == c {
		return path, nil
	}
	return WriteProvisionJobConfiguration(filepath.Dir(path), n)
}

// CarryExtensionJobOrigin is CarryServiceJobOrigin for the extensions job.
func CarryExtensionJobOrigin(path string, move func(string) string) (string, error) {
	c, _, err := readExtensionJobConfiguration(path, os.Geteuid())
	if err != nil {
		return path, err
	}
	n := c
	n.GatewayPublicURL = move(c.GatewayPublicURL)
	if n == c {
		return path, nil
	}
	return WriteExtensionJobConfiguration(filepath.Dir(path), n)
}
