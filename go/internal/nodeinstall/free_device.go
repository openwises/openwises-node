package nodeinstall

// Free tier node slot: one per device and per machine (owner
// 2026-11-11, freebenefit). A license is a Free tier license when it
// is the tier-granted license (product_ref FreeTierProductRef) with a
// single node slot; paid licenses and the Annual tier are never
// checked. Issue checks the account's browser devices and mailbox;
// the exchange adds the installer's machine hash. A refusal does not
// touch the account: it can still register, sign in and choose the
// Annual tier, and the case waits on the admin review page.

import (
	"database/sql"
	"errors"
	"regexp"

	"openwises/platform/internal/freebenefit"
	"openwises/platform/internal/licensing"
)

// FreeTierProductRef is licensing.TierProductRef (tier-granted license).
const FreeTierProductRef = licensing.TierProductRef

var machineRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// MachineOf returns the exchange body's machine hash (64 lowercase hex:
// SHA-256 of "openwises-node-machine:" + /etc/machine-id + ":" + DMI
// product UUID, computed by the installer), "" when absent or malformed.
func MachineOf(body map[string]any) string {
	m, _ := body["machine"].(string)
	if !machineRe.MatchString(m) {
		return ""
	}
	return m
}

// freeLicense reports whether owner's order is a Free tier license.
func (s *Service) freeLicense(owner, order string) (bool, error) {
	var ref string
	var max int64
	err := s.DB.QueryRow(`SELECT product_ref,max_instances FROM central_order_licenses WHERE owner_id=? AND order_id=?`,
		owner, order).Scan(&ref, &max)
	if errors.Is(err, sql.ErrNoRows) || missingTable(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Since 2026-11-21 every sharer license is free (tiers retired, all
	// get licensing.SharerNodeSlots): the one-account-per-device rule
	// applies to every tier-granted license, whatever its size.
	_ = max
	return ref == FreeTierProductRef, nil
}

// freeCheck applies the one-free-node-per-device rule to a Free tier
// claim of owner (machine = the installer's hash; exchange = the
// install-config exchange, where the hash is required).
func (s *Service) freeCheck(owner, order, machine string, exchange bool, now int64) error {
	if !s.FreeDevice {
		return nil
	}
	free, err := s.freeLicense(owner, order)
	if err != nil || !free {
		return err
	}
	if exchange && MachineOf(map[string]any{"machine": machine}) == "" {
		return ErrMachineRequired
	}
	var email sql.NullString
	if err := s.DB.QueryRow(`SELECT email FROM accounts WHERE id=?`, owner).Scan(&email); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var extra []string
	if k := freebenefit.MachineKey(machine); k != "" {
		extra = append(extra, k)
	}
	d, err := freebenefit.AcquireDB(s.DB, freebenefit.BenefitFreeNode, owner, email.String, extra, now)
	if err != nil {
		return err
	}
	if d.Allowed {
		return nil
	}
	if d.Reason == freebenefit.ReasonMachine {
		return ErrFreeMachine
	}
	return ErrFreeDevice
}
