package nodeconfig

// relays_admin.go — the relays.* operations (configuration channel, admin
// plane, and the customer-identity one-shot --relay-op):
//
//	relays.list     {}                                        -> {"relays":[…],"settings":{…}}
//	relays.save     {"id","url","region","state","test_only"} -> {"saved":true,"relay":{…}}
//	relays.settings {"action":"get"}                          -> {"settings":{…}}
//	                {"action":"default_all","value":true|false}
//	                {"action":"pilot_add|pilot_remove|opt_out_add|opt_out_remove","instance_id":"<id>"}
//	relays.pubkey   {}                                        -> {"public_key":"<base64 Ed25519>"}
//
// -15s: list rows carry the fleet fields (relays_fleet.go relayFull, never
// a secret) and settings.overrides; the fleet operations (detail, create,
// edit, state, secret, code, stats, drain, job, probe, delete, override,
// find, impact) are listed in relays_fleet.go.
//
// settings = {"default_all":bool,"pilot":[ids],"opt_out":[ids]}. Every
// change writes auth_audit "relay.save:<id>:<state>" or
// "relay.settings:<action>[:<target>]". Only the public key ever leaves.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

// ErrRelayRequest is the single refusal of an invalid relays.* request.
var ErrRelayRequest = errors.New("Invalid relay request")

// RelayManager serves relays.* for the customer accounts store.
type RelayManager struct {
	S         *Service
	Authorize func(context.Context, string) error
}

// UsesAccountsDB binds the manager to exactly this accounts database.
func (m RelayManager) UsesAccountsDB(db *sql.DB) bool {
	return m.S != nil && m.S.DB != nil && m.S.DB == db
}

// Perform runs one operation for an authenticated administrator.
func (m RelayManager) Perform(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	if m.S == nil || m.Authorize == nil || m.Authorize(ctx, actor) != nil {
		return nil, ErrRelayRequest
	}
	return m.S.RelayOp(operation, payload, "admin-plane:"+actor)
}

// RelayOp runs one relays.* operation (without the "relays." prefix or
// with it) as actor; callers authorise first.
func (s *Service) RelayOp(operation string, payload map[string]any, actor string) (map[string]any, error) {
	if payload == nil || actor == "" || len(actor) > 200 {
		return nil, ErrRelayRequest
	}
	op := trimRelayOp(operation)
	if res, handled, err := s.fleetOp(op, payload, actor); handled {
		return res, err
	}
	switch op {
	case "list":
		if len(payload) != 0 {
			return nil, ErrRelayRequest
		}
		list, err := s.RelayList()
		if err != nil {
			return nil, err
		}
		rows := []any{}
		now := s.now()
		for _, r := range list {
			rows = append(rows, s.relayFull(r, now, false))
		}
		st, err := s.relaySettingsView()
		if err != nil {
			return nil, err
		}
		st["overrides"] = s.relayOverrides()
		return map[string]any{"relays": rows, "settings": st, "now": now}, nil
	case "save":
		r, err := parseRelaySave(payload)
		if err != nil {
			return nil, err
		}
		saved, err := s.saveRelay(r, actor)
		if err != nil {
			return nil, err
		}
		return map[string]any{"saved": true, "relay": relayWire(saved)}, nil
	case "settings":
		return s.relaySettingsOp(payload, actor)
	case "pubkey":
		if len(payload) != 0 {
			return nil, ErrRelayRequest
		}
		pub, err := s.RelayPublicKey()
		if err != nil {
			return nil, err
		}
		return map[string]any{"public_key": pub}, nil
	}
	return nil, ErrRelayRequest
}

func trimRelayOp(op string) string {
	if len(op) > 7 && op[:7] == "relays." {
		return op[7:]
	}
	return op
}

func relayWire(r RelayInfo) map[string]any {
	return map[string]any{"id": r.ID, "url": r.URL, "region": r.Region, "state": r.State, "test_only": r.TestOnly,
		"created": r.Created, "updated": r.Updated}
}

func parseRelaySave(p map[string]any) (RelayInfo, error) {
	var r RelayInfo
	allowed := map[string]bool{"id": true, "url": true, "region": true, "state": true, "test_only": true}
	for k := range p {
		if !allowed[k] {
			return r, ErrRelayRequest
		}
	}
	id, _ := p["id"].(string)
	raw, _ := p["url"].(string)
	region, _ := p["region"].(string)
	state, _ := p["state"].(string)
	if !relayIDRe.MatchString(id) || !relayRegionRe.MatchString(region) || (state != relayStateActive && state != relayStateOff) {
		return r, ErrRelayRequest
	}
	u, ok := ValidRelayURL(raw)
	if !ok {
		return r, ErrRelayRequest
	}
	testOnly := false
	if v, has := p["test_only"]; has {
		b, ok := v.(bool)
		if !ok {
			return r, ErrRelayRequest
		}
		testOnly = b
	}
	return RelayInfo{ID: id, URL: u, Region: region, State: state, TestOnly: testOnly}, nil
}

// RelayList reads every relay, ordered by id.
func (s *Service) RelayList() ([]RelayInfo, error) {
	rows, err := s.DB.Query(`SELECT id,url,region,state,test_only,created,updated FROM relays ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RelayInfo{}
	for rows.Next() {
		var r RelayInfo
		var t int64
		if err := rows.Scan(&r.ID, &r.URL, &r.Region, &r.State, &t, &r.Created, &r.Updated); err != nil {
			return nil, err
		}
		r.TestOnly = t != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) saveRelay(r RelayInfo, actor string) (RelayInfo, error) {
	now := s.now()
	t := int64(0)
	if r.TestOnly {
		t = 1
	}
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO relays(id,url,region,state,test_only,created,updated) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET url=excluded.url,region=excluded.region,state=excluded.state,test_only=excluded.test_only,updated=excluded.updated`,
			r.ID, r.URL, r.Region, r.State, t, now, now); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "relay.save:"+r.ID+":"+r.State, now)
		return err
	})
	if err != nil {
		return r, err
	}
	err = s.DB.QueryRow(`SELECT created,updated FROM relays WHERE id=?`, r.ID).Scan(&r.Created, &r.Updated)
	return r, err
}

func (s *Service) relaySettingsView() (map[string]any, error) {
	rows, err := s.DB.Query(`SELECT scope,name,value FROM relay_settings ORDER BY scope,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := false
	pilot, opt := []any{}, []any{}
	for rows.Next() {
		var scope, name string
		var v int64
		if err := rows.Scan(&scope, &name, &v); err != nil {
			return nil, err
		}
		switch {
		case scope == relayScopeGlobal && name == relayDefaultAll:
			all = v != 0
		case name == relayEnabled && v != 0:
			pilot = append(pilot, scope)
		case name == relayOptOut && v != 0:
			opt = append(opt, scope)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"default_all": all, "pilot": pilot, "opt_out": opt}, nil
}

func (s *Service) relaySettingsOp(p map[string]any, actor string) (map[string]any, error) {
	action, _ := p["action"].(string)
	var scope, name, target string
	var value bool
	switch action {
	case "get":
		if len(p) != 1 {
			return nil, ErrRelayRequest
		}
		st, err := s.relaySettingsView()
		if err != nil {
			return nil, err
		}
		return map[string]any{"settings": st}, nil
	case "default_all":
		v, ok := p["value"].(bool)
		if len(p) != 2 || !ok {
			return nil, ErrRelayRequest
		}
		scope, name, value, target = relayScopeGlobal, relayDefaultAll, v, strconv.FormatBool(v)
	case "pilot_add", "pilot_remove", "opt_out_add", "opt_out_remove":
		id, ok := p["instance_id"].(string)
		if len(p) != 2 || !ok || !relayNodeRe.MatchString(id) || id == relayScopeGlobal {
			return nil, ErrRelayRequest
		}
		scope, target = id, id
		name = relayEnabled
		if action == "opt_out_add" || action == "opt_out_remove" {
			name = relayOptOut
		}
		value = action == "pilot_add" || action == "opt_out_add"
	default:
		return nil, ErrRelayRequest
	}
	now := s.now()
	v := int64(0)
	if value {
		v = 1
	}
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO relay_settings(scope,name,value,actor,updated) VALUES(?,?,?,?,?)
ON CONFLICT(scope,name) DO UPDATE SET value=excluded.value,actor=excluded.actor,updated=excluded.updated`, scope, name, v, actor, now); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "relay.settings:"+action+":"+target, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	st, err := s.relaySettingsView()
	if err != nil {
		return nil, err
	}
	return map[string]any{"settings": st}, nil
}
