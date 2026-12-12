package modproxy

// Port of platform/app/prompt_audit.py: independent prompt/content review
// policy and opt-in encrypted request-text capture.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"unicode/utf8"
)

// PromptAuditSchema is prompt_audit.SCHEMA.
const PromptAuditSchema = `CREATE TABLE IF NOT EXISTS request_audit_records (
 id INTEGER PRIMARY KEY,created_at INTEGER NOT NULL,user_id INTEGER,model TEXT NOT NULL,
 path TEXT NOT NULL,session_fp TEXT NOT NULL,text_enc BLOB NOT NULL,truncated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS request_audit_time ON request_audit_records(created_at);
CREATE TABLE IF NOT EXISTS review_events (
 id INTEGER PRIMARY KEY,created_at INTEGER NOT NULL,user_id INTEGER,kind TEXT NOT NULL,
 model TEXT NOT NULL,score INTEGER NOT NULL,rules TEXT NOT NULL,blocked INTEGER NOT NULL,mode TEXT NOT NULL);`

// ErrReview is the source ValueError of config/save (invalid kind, mode,
// thresholds or retention); messages are the source's.
type ErrReview struct{ Msg string }

func (e *ErrReview) Error() string { return e.Msg }

// PromptAudit holds the platform DB, kv cipher, environment and clock.
type PromptAudit struct {
	DB     *sql.DB
	Cipher Cipher
	// EnvMode is os.environ.get('MODPROXY_MODE','shadow') (not lowered).
	EnvMode string
	Now     func() int64
}

func (p *PromptAudit) kv() KV { return KV{DB: p.DB, Cipher: p.Cipher} }

// Init is prompt_audit.init.
func (p *PromptAudit) Init(ctx context.Context) error {
	for _, stmt := range strings.Split(PromptAuditSchema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := p.DB.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// ReviewConfig is the dict returned by prompt_audit.config.
type ReviewConfig struct {
	Mode, Effective string
	Flag, Block     *big.Int
	Capture         bool
	Days            *big.Int
}

// Config is prompt_audit.config(kind).
func (p *PromptAudit) Config(ctx context.Context, kind string) (ReviewConfig, error) {
	if kind != "prompt" && kind != "content" {
		return ReviewConfig{}, &ErrReview{"Invalid review kind"}
	}
	kv := p.kv()
	get := func(k string) (string, error) {
		v, _, err := kv.Get(ctx, k)
		return v, err
	}
	mode, err := get("review_" + kind + "_mode")
	if err != nil {
		return ReviewConfig{}, err
	}
	legacy, err := get("mod_mode")
	if err != nil {
		return ReviewConfig{}, err
	}
	if legacy == "" {
		legacy = p.EnvMode
	}
	// number(key, default): int(kv_get(key) or default), except ValueError:
	// int(default) (which may raise again).
	number := func(key string, def string) (*big.Int, error) {
		raw, err := get(key)
		if err != nil {
			return nil, err
		}
		if raw == "" {
			raw = def
		}
		if v, err := PyInt(raw); err == nil {
			return v, nil
		}
		return PyInt(def)
	}
	cfg := ReviewConfig{Mode: mode, Effective: mode}
	if mode == "" {
		cfg.Mode, cfg.Effective = "inherit", legacy
	}
	flagDef, err := get("mod_flag_score")
	if err != nil {
		return ReviewConfig{}, err
	}
	if flagDef == "" {
		flagDef = "5"
	}
	if cfg.Flag, err = number("review_"+kind+"_flag", flagDef); err != nil {
		return ReviewConfig{}, err
	}
	blockDef, err := get("mod_block_score")
	if err != nil {
		return ReviewConfig{}, err
	}
	if blockDef == "" {
		blockDef = "10"
	}
	if cfg.Block, err = number("review_"+kind+"_block", blockDef); err != nil {
		return ReviewConfig{}, err
	}
	capture, err := get("prompt_capture_enabled")
	if err != nil {
		return ReviewConfig{}, err
	}
	cfg.Capture = capture == "1"
	if cfg.Days, err = number("prompt_capture_days", "60"); err != nil {
		return ReviewConfig{}, err
	}
	return cfg, nil
}

// Save is prompt_audit.save(kind, form): validate everything, then write
// all values in one transaction, then purge.
func (p *PromptAudit) Save(ctx context.Context, kind string, form map[string]string) error {
	cur, err := p.Config(ctx, kind)
	if err != nil {
		return err
	}
	mode, ok := form["mode"]
	if !ok {
		mode = "inherit"
	}
	switch mode {
	case "inherit", "off", "shadow", "enforce":
	default:
		return &ErrReview{"Invalid review mode"}
	}
	bad := &ErrReview{"Invalid thresholds"}
	flag, err := PyInt(form["flag"])
	if err != nil {
		return bad
	}
	block, err := PyInt(form["block"])
	if err != nil {
		return bad
	}
	days := cur.Days
	if d, ok := form["days"]; ok {
		if days, err = PyInt(d); err != nil {
			return bad
		}
	}
	one, hundred, ninety := big.NewInt(1), big.NewInt(100), big.NewInt(90)
	if !(one.Cmp(flag) <= 0 && flag.Cmp(block) <= 0 && block.Cmp(hundred) <= 0) ||
		!(one.Cmp(days) <= 0 && days.Cmp(ninety) <= 0) {
		return &ErrReview{"Invalid thresholds or retention"}
	}
	type kvw struct {
		k   string
		v   string
		del bool
	}
	vals := []kvw{{"review_" + kind + "_mode", mode, mode == "inherit"},
		{"review_" + kind + "_flag", flag.String(), false}, {"review_" + kind + "_block", block.String(), false}}
	if kind == "prompt" {
		c := "0"
		if form["capture"] == "1" {
			c = "1"
		}
		vals = append(vals, kvw{"prompt_capture_enabled", c, false}, kvw{"prompt_capture_days", days.String(), false})
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	now := p.Now()
	for _, w := range vals {
		if w.del {
			if _, err := tx.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", w.k); err != nil {
				return err
			}
			continue
		}
		enc, err := p.Cipher.Encrypt(w.v)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO kv_store(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", w.k, enc, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return p.Purge(ctx)
}

var errRange = errors.New("modproxy: value exceeds SQLite INTEGER")

// Purge is prompt_audit.purge.
func (p *PromptAudit) Purge(ctx context.Context) error {
	cfg, err := p.Config(ctx, "prompt")
	if err != nil {
		return err
	}
	cut := new(big.Int).Mul(cfg.Days, big.NewInt(86400))
	cut.Sub(big.NewInt(p.Now()), cut)
	if !cut.IsInt64() {
		return errRange // sqlite3 OverflowError
	}
	_, err = p.DB.ExecContext(ctx, "DELETE FROM request_audit_records WHERE created_at<?", cut.Int64())
	return err
}

// truthyJSON is Python truthiness of a LoadsJSON value.
func truthyJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case Number:
		return !t.IsZero()
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case *Object:
		return len(t.Keys) > 0
	}
	return true
}

func objGet(o *Object, k string, def any) any {
	if v, ok := o.Get(k); ok {
		return v
	}
	return def
}

// Capture is prompt_audit.capture(payload, user_id, path, session).
func (p *PromptAudit) Capture(ctx context.Context, payload *Object, userID int64, path string, session any) error {
	cfg, err := p.Config(ctx, "prompt")
	if err != nil {
		return err
	}
	if !cfg.Capture {
		return nil
	}
	texts, err := ExtractCallerTexts(payload)
	if err != nil {
		return err
	}
	text := strings.Join(texts, "\n\n")
	rs, _ := runesWTF8(text)
	truncated := len(rs) > 32768
	if truncated {
		rs = rs[:32768]
	}
	text = wtf8(rs)
	fp := ""
	if truthyJSON(session) {
		s := wtf8(PyStr(session))
		if !utf8.ValidString(s) {
			return errCrypto // str(session).encode() fails on a surrogate
		}
		h := sha256.Sum256([]byte(s))
		fp = hex.EncodeToString(h[:])[:24]
	}
	model := pyPrefix(wtf8(PyStr(objGet(payload, "model", ""))), 200)
	enc, err := p.Cipher.Encrypt(text)
	if err != nil {
		return err
	}
	if !utf8.ValidString(model) || !utf8.ValidString(path) {
		return errCrypto
	}
	tr := 0
	if truncated {
		tr = 1
	}
	if _, err := p.DB.ExecContext(ctx, "INSERT INTO request_audit_records(created_at,user_id,model,path,session_fp,text_enc,truncated) VALUES(?,?,?,?,?,?,?)",
		p.Now(), userID, model, pyPrefix(path, 200), fp, enc, tr); err != nil {
		return err
	}
	return p.Purge(ctx)
}

// Split is prompt_audit.split(verdict, kind).
func Split(v Verdict, kind string) Verdict {
	var hits []Hit
	for _, h := range v.Hits {
		isPrompt := h.Category == "jailbreak" || h.Category == "extraction"
		if isPrompt == (kind == "prompt") {
			hits = append(hits, h)
		}
	}
	return finish(Verdict{Hits: hits})
}

// Legacy is the modproxy _effective() view passed to decisions.
type Legacy struct {
	Mode        string
	Flag, Block *big.Int
}

// Decision is one (kind, part, blocked, mode) tuple of decisions().
type Decision struct {
	Kind    string
	Part    Verdict
	Blocked bool
	Mode    string
}

// Decisions is prompt_audit.decisions; nil (not empty) when neither
// independent review mode is configured.
func (p *PromptAudit) Decisions(ctx context.Context, v Verdict, legacy Legacy) ([]Decision, bool, error) {
	kv := p.kv()
	pm, _, err := kv.Get(ctx, "review_prompt_mode")
	if err != nil {
		return nil, false, err
	}
	if pm == "" {
		cm, _, err := kv.Get(ctx, "review_content_mode")
		if err != nil {
			return nil, false, err
		}
		if cm == "" {
			return nil, false, nil
		}
	}
	out := []Decision{}
	for _, kind := range []string{"prompt", "content"} {
		cfg, err := p.Config(ctx, kind)
		if err != nil {
			return nil, false, err
		}
		if cfg.Mode == "inherit" {
			cfg.Effective, cfg.Flag, cfg.Block = legacy.Mode, legacy.Flag, legacy.Block
		}
		if cfg.Effective == "off" {
			continue
		}
		part := Split(v, kind)
		score := big.NewInt(int64(part.Score))
		if len(part.Hits) > 0 && (part.Severe() || score.Cmp(cfg.Flag) >= 0) {
			blocked := cfg.Effective == "enforce" && (part.Severe() || score.Cmp(cfg.Block) >= 0)
			out = append(out, Decision{kind, part, blocked, cfg.Effective})
		}
	}
	return out, true, nil
}

// RecordDecisions is prompt_audit.record_decisions (one transaction).
func (p *PromptAudit) RecordDecisions(ctx context.Context, ds []Decision, userID int64, model any) error {
	m := pyPrefix(wtf8(PyStr(model)), 200)
	if !utf8.ValidString(m) {
		return errCrypto
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, d := range ds {
		if !utf8.ValidString(d.Mode) {
			return errCrypto
		}
		rules := make([]string, len(d.Part.Hits))
		for i, h := range d.Part.Hits {
			rules[i] = h.RuleID
		}
		b := 0
		if d.Blocked {
			b = 1
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO review_events(created_at,user_id,kind,model,score,rules,blocked,mode) VALUES(?,?,?,?,?,?,?,?)",
			p.Now(), userID, d.Kind, m, d.Part.Score, strings.Join(rules, ","), b, d.Mode); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReviewEvent / AuditRecord are prompt_audit.page rows.
type ReviewEvent struct {
	ID, CreatedAt int64
	UserID        *int64
	Kind, Model   string
	Score         int64
	Rules         string
	Blocked       bool
	Mode          string
	Username      *string
}

// AuditRecord is a request_audit_records row without its text.
type AuditRecord struct {
	ID, CreatedAt int64
	UserID        *int64
	Model         string
	SessionFP     string
	Truncated     bool
	Username      *string
}

// Page is prompt_audit.page(kind): purge, then the latest 100 events of the
// kind and (for prompt) the latest 50 capture records.
func (p *PromptAudit) Page(ctx context.Context, kind string) ([]ReviewEvent, []AuditRecord, error) {
	if err := p.Purge(ctx); err != nil {
		return nil, nil, err
	}
	rows, err := p.DB.QueryContext(ctx, "SELECT e.id,e.created_at,e.user_id,e.kind,e.model,e.score,e.rules,e.blocked,e.mode,u.username FROM review_events e LEFT JOIN users u ON u.id=e.user_id WHERE kind=? ORDER BY e.id DESC LIMIT 100", kind)
	if err != nil {
		return nil, nil, err
	}
	var events []ReviewEvent
	for rows.Next() {
		var e ReviewEvent
		var uid sql.NullInt64
		var un sql.NullString
		if err := rows.Scan(&e.ID, &e.CreatedAt, &uid, &e.Kind, &e.Model, &e.Score, &e.Rules, &e.Blocked, &e.Mode, &un); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if uid.Valid {
			e.UserID = &uid.Int64
		}
		if un.Valid {
			e.Username = &un.String
		}
		events = append(events, e)
	}
	rows.Close()
	if kind != "prompt" {
		return events, nil, nil
	}
	rows, err = p.DB.QueryContext(ctx, "SELECT r.id,r.created_at,r.user_id,r.model,r.session_fp,r.truncated,u.username FROM request_audit_records r LEFT JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 50")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var recs []AuditRecord
	for rows.Next() {
		var r AuditRecord
		var uid sql.NullInt64
		var un sql.NullString
		if err := rows.Scan(&r.ID, &r.CreatedAt, &uid, &r.Model, &r.SessionFP, &r.Truncated, &un); err != nil {
			return nil, nil, err
		}
		if uid.Valid {
			r.UserID = &uid.Int64
		}
		if un.Valid {
			r.Username = &un.String
		}
		recs = append(recs, r)
	}
	return events, recs, rows.Err()
}

// Text is prompt_audit.text(record_id): decrypted capture text, or false.
func (p *PromptAudit) Text(ctx context.Context, id int64) (string, bool, error) {
	var blob []byte
	err := p.DB.QueryRowContext(ctx, "SELECT text_enc FROM request_audit_records WHERE id=?", id).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	s, err := p.Cipher.Decrypt(blob)
	if err != nil {
		return "", false, err
	}
	return s, true, nil
}
