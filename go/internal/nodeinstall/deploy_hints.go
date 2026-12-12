package nodeinstall

// deploy_hints.go — what the deploy step says about the node it installs
// (Kris 2026-11-22, frictionless): the Desktop deploy flow may send the
// computer's time zone / locale (provisional listing location,
// nodelocale), and the deploy step is where the owner agrees to public
// listing. Listing is the default of the deploy step; only an explicit
// 「不公开」 (listing=false) opts out. When the code is used, the hints
// move to the instance: the zone into node_locale_hints, the listing
// consent into instance_network_consent_pending (hub/tunnels.go turns it
// into the network policy once the device is active — the same path as
// the 「确认绑定」 checkbox).

import (
	"database/sql"
	"errors"

	"openwises/platform/internal/nodelocale"
)

// DeployHintSchema is the additive DDL (applied by Initialize with Schema).
var DeployHintSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_install_code_hints(code_hash TEXT PRIMARY KEY,tz TEXT NOT NULL DEFAULT '',locale TEXT NOT NULL DEFAULT '',
    listing INTEGER NOT NULL DEFAULT 1,created INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, DeployHintSchema...) }

// MarkDeployHints records the deploy step's time zone, locale and listing
// choice for an issued code (invalid tz / locale are dropped).
func (s *Service) MarkDeployHints(code, tz, locale string, listing bool) error {
	if !codeRe.MatchString(code) {
		return ErrInvalidCode
	}
	l := 0
	if listing {
		l = 1
	}
	_, err := s.DB.Exec(`INSERT INTO node_install_code_hints(code_hash,tz,locale,listing,created) VALUES(?,?,?,?,?)
 ON CONFLICT(code_hash) DO UPDATE SET tz=excluded.tz,locale=excluded.locale,listing=excluded.listing`,
		hashCode(code), nodelocale.CleanTimezone(tz), nodelocale.CleanLocale(locale), l, s.Now())
	return err
}

// applyDeployHints moves a used code's hints to instanceID (best effort
// for the zone; the listing consent defaults to yes without a hint row).
func (s *Service) applyDeployHints(codeHash, instanceID, owner string, now int64) error {
	var tz, locale string
	listing := int64(1)
	err := s.DB.QueryRow(`SELECT tz,locale,listing FROM node_install_code_hints WHERE code_hash=?`, codeHash).Scan(&tz, &locale, &listing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTableErr(err) {
		return err
	}
	if tz != "" {
		if err := nodelocale.RecordLocaleHint(nodelocale.SQLHintExec(s.DB), instanceID, tz, locale, nodelocale.SourceDesktop, now); err != nil {
			return err
		}
	}
	if owner == "" {
		return nil
	}
	if listing != 1 {
		// 「不公开」 in the deploy step = automatic networking off (-16).
		if err := s.optOutFromHint(owner, instanceID, now); err != nil && !missingTableErr(err) {
			return err
		}
		return nil
	}
	if !s.AutoNetworkAllowed(instanceID) {
		return nil // switched off by the owner, or suspended
	}
	_, err = s.DB.Exec(`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES(?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,created=excluded.created`, instanceID, owner, now)
	if err != nil && missingTableErr(err) {
		return nil // centres without the hub tables (tests, staging)
	}
	return err
}
