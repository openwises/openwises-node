package directory

import (
	"database/sql"
	"errors"
)

// Signals ports directory_status.DirectorySignals: the verified
// ingestion adapter. Initialization is explicit; no public route writes
// here, exactly as in Python.
type Signals struct {
	a AccountsPort
}

// NewSignals binds the signal store to the accounts database.
func NewSignals(accounts AccountsPort) *Signals { return &Signals{a: accounts} }

// Initialize creates the directory_signals table.
func (s *Signals) Initialize() error {
	_, err := s.a.DB().Exec(`CREATE TABLE IF NOT EXISTS directory_signals(
   site_id TEXT PRIMARY KEY,domain TEXT NOT NULL,heartbeat_at INTEGER NOT NULL,
   checked_at INTEGER NOT NULL,service_ok INTEGER NOT NULL CHECK(service_ok IN (0,1)))`)
	return err
}

// RecordVerified ports DirectorySignals.record_verified. The caller
// MUST pass the authenticated site ID, never a self-asserted domain.
func (s *Signals) RecordVerified(siteID, domain string, heartbeatAt, checkedAt int64, serviceOK bool) error {
	now := s.a.Now()
	if heartbeatAt < 0 || heartbeatAt > now || checkedAt < 0 || checkedAt > now {
		return errors.New("Invalid evidence.")
	}
	db := s.a.DB()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var siteDomain string
	var deployed int64
	err = tx.QueryRow(`SELECT domain,deployed FROM partner_sites WHERE id=?`, siteID).Scan(&siteDomain, &deployed)
	if err != nil || deployed == 0 || siteDomain != domain {
		return errors.New("Unverified site.")
	}
	var oldDomain string
	var oldHB, oldCK int64
	err = tx.QueryRow(`SELECT domain,heartbeat_at,checked_at FROM directory_signals WHERE site_id=?`, siteID).Scan(&oldDomain, &oldHB, &oldCK)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && oldDomain == domain && (heartbeatAt <= oldHB || checkedAt <= oldCK) {
		return errors.New("Replayed or out-of-order evidence.")
	}
	okInt := int64(0)
	if serviceOK {
		okInt = 1
	}
	if _, err := tx.Exec(`INSERT INTO directory_signals VALUES(?,?,?,?,?) ON CONFLICT(site_id) DO UPDATE SET
    domain=excluded.domain,heartbeat_at=excluded.heartbeat_at,checked_at=excluded.checked_at,service_ok=excluded.service_ok`,
		siteID, domain, heartbeatAt, checkedAt, okInt); err != nil {
		return err
	}
	return tx.Commit()
}

// Public ports DirectorySignals.public: the evidence map for enabled,
// deployed sites; empty when the table does not exist yet.
func (s *Signals) Public() (map[string]*Evidence, error) {
	db := s.a.DB()
	var exists int
	err := db.QueryRow(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='directory_signals'`).Scan(&exists)
	if err == sql.ErrNoRows {
		return map[string]*Evidence{}, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT s.domain,s.heartbeat_at,s.checked_at,s.service_ok FROM directory_signals s JOIN partner_sites p
    ON p.id=s.site_id AND p.domain=s.domain WHERE p.enabled=1 AND p.deployed=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Evidence{}
	for rows.Next() {
		var domain string
		var hb, ck, ok int64
		if err := rows.Scan(&domain, &hb, &ck, &ok); err != nil {
			return nil, err
		}
		hbV, ckV := hb, ck
		okV := ok != 0
		out[domain] = &Evidence{Domain: domain, HeartbeatAt: &hbV, CheckedAt: &ckV, ServiceOK: &okV}
	}
	return out, rows.Err()
}
