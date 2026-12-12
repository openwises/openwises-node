package agent

// owner_rebind.go — the agent side of the owner rebind (node 1.0.19, spec
// docs/node-owner-rebind-spec.md; centre PR #164). After an admin node
// transfer the centre hands one signed token over the node-config exchange
// (cap owner_rebind); the agent verifies it (licensing.VerifyOwnerRebind,
// the receipt trust of its config), stages it, acks "accepted", waits for
// the centre's "acked", then swaps its binding and restarts on it:
//
//	staged    owner-rebind.json written (0600, temp + fsync + rename)
//	applying  config.json + credentials.json copied to owner-rebind.rollback/
//	switched  config binding renamed in first, credentials context second
//	          (a kept new-owner grant is adopted, else the access token is
//	          dropped so the next heartbeat refreshes as the new owner);
//	          the agent exits (systemd restarts it on the new binding);
//	          after the restart the heartbeat journal row moves to the new
//	          binding (revision = the rebind's revision)
//	applied   the credentials hold a fresh grant for the new owner (Tokens
//	          checks subject == binding owner): ack "applied"
//	failed    verify failed (ack failed + code, nothing changed) or the
//	          new owner's grant never came (rollback from the copies, ack
//	          failed grant_rejected)
//
// A crash in applying is finished at the next start from the copies
// (ResumeOwnerRebind, before the config is read). Never applied when the
// token's instance differs from this node's (VerifyOwnerRebind: instance)
// nor when the config's instance differs (code instance). Seats never stop:
// nothing here touches the instance web. Logs carry ids only, never the
// token, the nonce or a key.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

const (
	ownerRebindName     = "owner-rebind.json"
	ownerRebindRollback = "owner-rebind.rollback"
	// RebindGrantWait: how long a switched rebind waits for the new
	// owner's grant before it rolls back (seconds).
	RebindGrantWait = 1800
	// RebindRestartCode is the agent's exit status after the switch
	// (Restart=on-failure starts it again on the new binding).
	RebindRestartCode = 75
)

type rebindBinding struct {
	OwnerID    string `json:"owner_id"`
	OrderID    string `json:"order_id"`
	LicenseID  string `json:"license_id"`
	InstanceID string `json:"instance_id"`
}

func toRB(b licensing.Binding) rebindBinding {
	return rebindBinding{b.OwnerID, b.OrderID, b.LicenseID, b.InstanceID}
}
func (b rebindBinding) binding() licensing.Binding {
	return licensing.Binding{OwnerID: b.OwnerID, OrderID: b.OrderID, LicenseID: b.LicenseID, InstanceID: b.InstanceID}
}

type rebindSeen struct {
	JTI string `json:"jti"`
	Exp int64  `json:"exp"`
}

// rebindState is owner-rebind.json.
type rebindState struct {
	SchemaVersion int           `json:"schema_version"`
	Phase         string        `json:"phase"`
	RebindID      string        `json:"rebind_id"`
	JTI           string        `json:"jti,omitempty"`
	Revision      int64         `json:"revision,omitempty"`
	Exp           int64         `json:"exp,omitempty"`
	From          rebindBinding `json:"from"`
	To            rebindBinding `json:"to"`
	Ack           string        `json:"ack"`
	AckCode       string        `json:"ack_code"`
	AckDone       bool          `json:"ack_done"`
	SwitchedAt    int64         `json:"switched_at,omitempty"`
	JournalMoved  bool          `json:"journal_moved,omitempty"`
	// WipeAt: a failed rebind wipes a kept new-owner grant once the
	// centre took the failed ack, at the latest then (unix seconds)
	WipeAt int64        `json:"wipe_at,omitempty"`
	Seen   []rebindSeen `json:"seen"`
}

func readRebindState(dir string) (*rebindState, error) {
	f, err := connectivity.OpenPrivateFile(filepath.Join(dir, ownerRebindName), os.O_RDONLY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, fmt.Errorf("owner rebind state too large")
	}
	var st rebindState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.SchemaVersion != 1 {
		return nil, fmt.Errorf("owner rebind state shape")
	}
	return &st, nil
}

// writePrivate replaces path with data: private temp file, fsync, rename,
// directory fsync.
func writePrivate(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.tmp-%d", path, time.Now().UnixNano())
	f, err := connectivity.OpenPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return connectivity.FsyncDir(filepath.Dir(path))
}

func writeRebindState(dir string, st *rebindState) error {
	st.SchemaVersion = 1
	if st.Seen == nil {
		st.Seen = []rebindSeen{}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, ownerRebindName), append(raw, '\n'))
}

func readPrivate(path string, max int64) ([]byte, error) {
	f, err := connectivity.OpenPrivateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, fmt.Errorf("file too large")
	}
	return raw, nil
}

// setBinding rewrites the binding record at key path in a JSON document
// (owner, order, license; the instance must already be to's).
func setBinding(raw []byte, path []string, to rebindBinding) ([]byte, error) {
	v, err := connectivity.ParseOrderedJSON(raw)
	if err != nil {
		return nil, err
	}
	root, ok := v.(*connectivity.Record)
	if !ok {
		return nil, fmt.Errorf("document shape")
	}
	cur := root
	for _, k := range path {
		next, present := cur.Get(k)
		r, isRec := next.(*connectivity.Record)
		if !present || !isRec {
			return nil, fmt.Errorf("binding shape")
		}
		cur = r
	}
	if id, _ := cur.Str("instance_id"); id != to.InstanceID {
		return nil, errRebindInstance
	}
	cur.Set("owner_id", to.OwnerID)
	cur.Set("order_id", to.OrderID)
	cur.Set("license_id", to.LicenseID)
	return root.MarshalJSON()
}

var errRebindInstance = errors.New("owner rebind: instance differs")

// switchFiles writes the new config and credentials from the rollback
// copies: config first, credentials second.
func switchFiles(stateDir, configPath string, st *rebindState) error {
	rb := filepath.Join(stateDir, ownerRebindRollback)
	cfgRaw, err := readPrivate(filepath.Join(rb, "config.json"), 16384)
	if err != nil {
		return err
	}
	credRaw, err := readPrivate(filepath.Join(rb, "credentials.json"), 32768)
	if err != nil {
		return err
	}
	newCfg, err := setBinding(cfgRaw, []string{"binding"}, st.To)
	if err != nil {
		return err
	}
	newCred, err := setBinding(credRaw, []string{"context", "binding"}, st.To)
	if err != nil {
		return err
	}
	v, err := connectivity.ParseOrderedJSON(newCred)
	if err != nil {
		return err
	}
	rec := v.(*connectivity.Record)
	if g, ok := connectivity.PendingGrantOf(rec); ok && g.Subject == st.To.OwnerID {
		// adopt the new owner's grant the centre already gave (spec §5)
		rec.Set("access", g.Access)
		rec.Set("refresh", g.Refresh)
		rec.Set("access_expires_at", g.AccessExpiresAt)
	} else {
		// the cached access ends now: the next heartbeat refreshes as the
		// new owner. "now", not 0 (1.0.21): the instance proof accepts an
		// access that lapsed within its grace, so the centre's proof checks
		// keep answering through the restart (0 gave a ~15 s 404 gap)
		rec.Set("access_expires_at", time.Now().UnixMilli())
	}
	rec.Pop("pending_grant")
	if newCred, err = rec.MarshalJSON(); err != nil {
		return err
	}
	if err := writePrivate(configPath, newCfg); err != nil {
		return err
	}
	return writePrivate(filepath.Join(stateDir, "credentials.json"), newCred)
}

// ResumeOwnerRebind finishes a switch a crash interrupted (phase applying).
// Called before the agent reads its config.
func ResumeOwnerRebind(stateDir, configPath string, logf func(string, ...any)) error {
	st, err := readRebindState(stateDir)
	if err != nil || st == nil || st.Phase != "applying" {
		return err
	}
	if err := switchFiles(stateDir, configPath, st); err != nil {
		return err
	}
	st.Phase, st.SwitchedAt = "switched", time.Now().Unix()
	if logf != nil {
		logf("owner rebind %s: switch finished after restart (revision %d)", st.RebindID, st.Revision)
	}
	return writeRebindState(stateDir, st)
}

// OwnerRebinder runs the rebind for the orders sync (nodeconfig.go).
type OwnerRebinder struct {
	StateDir   string
	ConfigPath string
	Binding    *licensing.Binding
	Trust      *licensing.ReceiptTrust
	Journal    *licensing.StateJournal
	Creds      *connectivity.AgentCredentials
	Clock      func() float64
	Logf       func(string, ...any)
	// Restart ends the process after the switch (default: exit
	// RebindRestartCode).
	Restart func()
}

func (r *OwnerRebinder) now() int64 {
	if r.Clock != nil {
		return int64(r.Clock())
	}
	return time.Now().Unix()
}

func (r *OwnerRebinder) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *OwnerRebinder) restart() {
	if r.Restart != nil {
		r.Restart()
		return
	}
	os.Exit(RebindRestartCode)
}

// Ack is the ack to send with the next exchange (nil = none).
func (r *OwnerRebinder) Ack() *connectivity.RebindAck {
	st, err := readRebindState(r.StateDir)
	if err != nil || st == nil || st.Ack == "" || st.AckDone {
		return nil
	}
	return &connectivity.RebindAck{RebindID: st.RebindID, Status: st.Ack, Code: st.AckCode}
}

// rebindIDOf reads rebind_id from an unverified token, only to address a
// failed ack ("" = not readable).
func rebindIDOf(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 8192 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		RebindID string `json:"rebind_id"`
	}
	if json.Unmarshal(raw, &c) != nil || !connectivity.ValidRebindAck(&connectivity.RebindAck{RebindID: c.RebindID, Status: "accepted"}) {
		return ""
	}
	return c.RebindID
}

// Handle takes one node-config reply (the request declared the cap).
func (r *OwnerRebinder) Handle(reply *connectivity.NodeConfigReply) error {
	st, err := readRebindState(r.StateDir)
	if err != nil {
		return err
	}
	now := r.now()
	// the centre's answer to our ack
	if st != nil && reply.RebindAckID == st.RebindID && !st.AckDone {
		want := map[string]string{"accepted": "acked", "applied": "applied", "failed": "failed"}[st.Ack]
		if reply.RebindAckState == want || (st.Ack == "applied" && reply.RebindAckState == "done") {
			st.AckDone = true
			if err := writeRebindState(r.StateDir, st); err != nil {
				return err
			}
		}
	}
	if st != nil && st.Phase == "staged" && now >= st.Exp {
		return r.fail(st, "expired")
	}
	if st != nil && st.Phase == "failed" && (st.AckDone || (st.WipeAt > 0 && now >= st.WipeAt)) {
		// a failed or expired rebind: the kept grant is wiped, never kept
		if err := r.wipePendingGrant(); err != nil {
			return err
		}
	}
	if st != nil && st.Phase == "staged" && st.Ack == "accepted" && st.AckDone {
		return r.apply(st)
	}
	if st != nil && st.Phase == "switched" {
		return r.afterSwitch(st, now)
	}
	if reply.RebindToken == "" {
		return nil
	}
	if st != nil && (st.Phase == "staged" || st.Phase == "applying") {
		return nil // in progress; the pending ack is re-sent until answered
	}
	seen := []rebindSeen{}
	if st != nil {
		for _, s := range st.Seen {
			if s.Exp > now {
				seen = append(seen, s)
			}
		}
		if st.RebindID == rebindIDOf(reply.RebindToken) && (st.Phase == "failed" || st.Phase == "applied") {
			// the same rebind again: the last ack is re-sent (Ack), nothing else
			if st.AckDone {
				st.AckDone = false
				return writeRebindState(r.StateDir, st)
			}
			return nil
		}
	}
	last, err := r.Journal.LastRevision(r.Binding)
	if err != nil {
		return err
	}
	isSeen := func(n string) bool {
		for _, s := range seen {
			if s.JTI == n {
				return true
			}
		}
		return false
	}
	rb, verr := licensing.VerifyOwnerRebind(reply.RebindToken, r.Trust, r.Binding, last, isSeen, now)
	if verr != nil {
		code := "malformed"
		var re *licensing.RebindError
		if errors.As(verr, &re) {
			code = re.Code
		}
		id := rebindIDOf(reply.RebindToken)
		if id == "" {
			r.logf("owner rebind: unreadable token refused (%s)", code)
			return nil
		}
		r.logf("owner rebind %s: refused (%s)", id, code)
		return writeRebindState(r.StateDir, &rebindState{Phase: "failed", RebindID: id, From: toRB(*r.Binding),
			Ack: "failed", AckCode: code, Seen: seen, WipeAt: now + rebindWipeAfter})
	}
	r.logf("owner rebind %s: verified, staged (revision %d)", rb.RebindID, rb.Revision)
	return writeRebindState(r.StateDir, &rebindState{Phase: "staged", RebindID: rb.RebindID, JTI: rb.Nonce,
		Revision: rb.Revision, Exp: rb.Expires, From: toRB(rb.From), To: toRB(rb.To), Ack: "accepted", Seen: seen})
}

// apply is step 4: rollback copies, the switch, the restart.
func (r *OwnerRebinder) apply(st *rebindState) error {
	if st.To.InstanceID != r.Binding.InstanceID || st.From.binding() != *r.Binding {
		return r.fail(st, "instance")
	}
	if r.now() >= st.Exp {
		return r.fail(st, "expired")
	}
	err := r.Creds.Locked(func() error {
		rb := filepath.Join(r.StateDir, ownerRebindRollback)
		if err := os.MkdirAll(rb, 0o700); err != nil {
			return err
		}
		for src, dst := range map[string]string{r.ConfigPath: "config.json", filepath.Join(r.StateDir, "credentials.json"): "credentials.json"} {
			raw, err := readPrivate(src, 32768)
			if err != nil {
				return err
			}
			if err := writePrivate(filepath.Join(rb, dst), raw); err != nil {
				return err
			}
		}
		st.Phase = "applying"
		if err := writeRebindState(r.StateDir, st); err != nil {
			return err
		}
		if err := switchFiles(r.StateDir, r.ConfigPath, st); err != nil {
			r.restoreLocked()
			return err
		}
		st.Phase, st.SwitchedAt = "switched", r.now()
		return writeRebindState(r.StateDir, st)
	})
	if err != nil {
		code := "apply_io"
		if errors.Is(err, errRebindInstance) {
			code = "instance"
		}
		if connectivity.IsLockHeld(err) {
			return nil // next exchange
		}
		return r.fail(st, code)
	}
	r.logf("owner rebind %s: binding switched (revision %d); restarting on it", st.RebindID, st.Revision)
	r.restart()
	return nil
}

// afterSwitch runs on the new binding: journal move, then applied once the
// new owner's grant is in place.
func (r *OwnerRebinder) afterSwitch(st *rebindState, now int64) error {
	if st.To.binding() != *r.Binding {
		return nil // not restarted yet
	}
	if !st.JournalMoved {
		from, to := st.From.binding(), st.To.binding()
		if err := r.Journal.MoveBinding(&from, &to, st.Revision); err != nil {
			return r.rollback(st, "journal")
		}
		st.JournalMoved = true
		if err := writeRebindState(r.StateDir, st); err != nil {
			return err
		}
	}
	view, err := r.Creds.View()
	if err == nil && view.Phase == "ready" && !view.PendingGrant && view.AccessValidUntil > now*1000 {
		st.Phase, st.Ack, st.AckCode, st.AckDone = "applied", "applied", "", false
		st.Seen = append(st.Seen, rebindSeen{JTI: st.JTI, Exp: st.Exp})
		os.RemoveAll(filepath.Join(r.StateDir, ownerRebindRollback))
		r.logf("owner rebind %s: applied", st.RebindID)
		return writeRebindState(r.StateDir, st)
	}
	if now-st.SwitchedAt > RebindGrantWait {
		return r.rollback(st, "grant_rejected")
	}
	return nil
}

// restoreLocked puts the rollback copies back (credentials lock held).
func (r *OwnerRebinder) restoreLocked() {
	rb := filepath.Join(r.StateDir, ownerRebindRollback)
	if raw, err := readPrivate(filepath.Join(rb, "config.json"), 16384); err == nil {
		_ = writePrivate(r.ConfigPath, raw)
	}
	if raw, err := readPrivate(filepath.Join(rb, "credentials.json"), 32768); err == nil {
		_ = writePrivate(filepath.Join(r.StateDir, "credentials.json"), raw)
	}
}

// rollback undoes a switch (spec §7) and restarts on the old binding.
func (r *OwnerRebinder) rollback(st *rebindState, code string) error {
	err := r.Creds.Locked(func() error {
		r.restoreLocked()
		if st.JournalMoved {
			from, to := st.From.binding(), st.To.binding()
			_ = r.Journal.MoveBinding(&to, &from, 0)
		}
		return nil
	})
	if err != nil && connectivity.IsLockHeld(err) {
		return nil
	}
	if ferr := r.fail(st, code); ferr != nil {
		return ferr
	}
	r.logf("owner rebind %s: rolled back (%s); restarting on the previous binding", st.RebindID, code)
	r.restart()
	return nil
}

// rebindWipeAfter: how long a failed rebind keeps the new-owner grant to
// deliver its failed ack (seconds).
const rebindWipeAfter = 3600

// wipePendingGrant removes a kept foreign-subject grant from the
// credentials record (the node's own tokens stay as they are).
func (r *OwnerRebinder) wipePendingGrant() error {
	err := r.Creds.Locked(func() error {
		rec, err := r.Creds.Read()
		if err != nil {
			return err
		}
		if !rec.Has("pending_grant") {
			return nil
		}
		rec.Pop("pending_grant")
		r.logf("owner rebind: kept grant wiped")
		return r.Creds.Write(rec)
	})
	if err != nil && connectivity.IsLockHeld(err) {
		return nil
	}
	return err
}

func (r *OwnerRebinder) fail(st *rebindState, code string) error {
	st.Phase, st.Ack, st.AckCode, st.AckDone = "failed", "failed", code, false
	st.WipeAt = r.now() + rebindWipeAfter
	if st.JTI != "" {
		st.Seen = append(st.Seen, rebindSeen{JTI: st.JTI, Exp: st.Exp})
	}
	r.logf("owner rebind %s: failed (%s)", st.RebindID, code)
	return writeRebindState(r.StateDir, st)
}

// PendingGrant reports a kept new-owner grant in the credentials record.
func (r *OwnerRebinder) PendingGrant() bool {
	v, err := r.Creds.View()
	return err == nil && v.PendingGrant
}

// Pending reports a staged or switching rebind (seats keep running; the
// receipt refusals of that window are expected).
func (r *OwnerRebinder) Pending() bool {
	st, err := readRebindState(r.StateDir)
	return err == nil && st != nil && (st.Phase == "staged" || st.Phase == "applying" || st.Phase == "switched")
}
