package liveentry

// Node hostname move, operator one-shots (owner 2026-11-13: node
// hostnames start with ows). MoveNodeHostname gives one live node its
// ows<hex> name on the same tunnel (cfprovider.Rehost), then moves the
// registry row (old name kept as previous_hostname, so the proof check can
// still use it until the node's agent picked up the new name) and the
// directory visit/like counters. The agent learns the new name from its
// next connector delivery and rewrites the node's public origin; the old
// name keeps routing to the node, which redirects browsers to the new one.
// RetireNodeHostname removes the old name one release later.

import (
	"errors"
	"fmt"
	"strings"

	"openwises/platform/internal/connectivity"
)

func (h *HubAssembly) moveReady() error {
	if h == nil || h.Registry == nil || h.Provider == nil || h.Broker == nil {
		return errors.New("hub with a Cloudflare provider required")
	}
	return nil
}

// MoveNodeHostname moves instanceID to its own ows name; idempotent.
func (h *HubAssembly) MoveNodeHostname(instanceID string) (oldHost, newHost string, err error) {
	if err := h.moveReady(); err != nil {
		return "", "", err
	}
	row, err := h.Registry.Row(instanceID)
	if err != nil {
		return "", "", err
	}
	if row == nil {
		return "", "", fmt.Errorf("instance %s not registered", instanceID)
	}
	current, _ := row["hostname"].(string)
	zone := current[strings.Index(current, ".")+1:]
	if strings.HasPrefix(current, "ows") {
		prev, _ := row["previous_hostname"].(string)
		return prev, current, nil
	}
	newHost = connectivity.MovedHostname(current, zone)
	if newHost == "" {
		return "", "", fmt.Errorf("instance %s has no movable hostname (%s)", instanceID, current)
	}
	if err := h.Provider.Rehost(h.Broker.Allocation(instanceID), newHost); err != nil {
		return current, newHost, fmt.Errorf("provider: %w", err)
	}
	if err := h.Registry.MoveHostname(instanceID, current, newHost); err != nil {
		return current, newHost, fmt.Errorf("registry: %w", err)
	}
	if h.Directory != nil {
		if err := h.Directory.MoveDomainStats(current, newHost); err != nil {
			return current, newHost, fmt.Errorf("directory stats: %w", err)
		}
	}
	return current, newHost, nil
}

// RetireNodeHostname removes the previous (pre-move) name of instanceID:
// its tunnel rule and DNS record, then the registry's memory of it.
func (h *HubAssembly) RetireNodeHostname(instanceID string) (string, error) {
	if err := h.moveReady(); err != nil {
		return "", err
	}
	row, err := h.Registry.Row(instanceID)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", fmt.Errorf("instance %s not registered", instanceID)
	}
	prev, _ := row["previous_hostname"].(string)
	if prev == "" {
		return "", nil
	}
	if err := h.Provider.RetireLegacyHostname(h.Broker.Allocation(instanceID), prev); err != nil {
		return prev, fmt.Errorf("provider: %w", err)
	}
	return prev, h.Registry.ClearPreviousHostname(instanceID)
}
