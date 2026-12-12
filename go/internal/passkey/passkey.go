// Package passkey ports platform/app/passkeys.py at main a23e646:
// user WebAuthn passkeys for customer instances, with the Python
// module's storage shape (user_passkeys + passkey_challenges), its
// challenge binding (SHA-256 of the session CSRF token), its limits
// (300s challenge TTL, at most 1024 outstanding challenges, at most
// 10 credentials per user), its user-handle pinning ("user:<id>") and
// its sign-count compare-and-swap on authentication. Stored
// credential public keys are COSE bytes, byte-compatible with the
// Python webauthn library's format, so existing enrollments verify
// unchanged (replay fixtures in this package prove it).
package passkey

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrUser mirrors the Python UserError: its message is user-facing
// and bilingual in the source.
var ErrUser = errors.New("passkey: user error")

func userError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUser, fmt.Sprintf(format, args...))
}

// User is the instance user the passkey flows act on.
type User struct {
	ID          int64
	Username    string
	Status      string // "invited" users cannot authenticate
	HasPassword bool
}

// ListedKey is one row of Listed().
type ListedKey struct {
	ID        string `json:"id"` // hex credential id, as the Python listed() returns
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
}

// AuditFunc records an audit row (the Python code writes via
// app.db.audit); detail strings never contain secrets.
type AuditFunc func(username, action, target, detail string)

// LoadUserFunc resolves an instance user by id.
type LoadUserFunc func(id int64) (*User, error)

// Store is the passkey service over one instance database.
type Store struct {
	db       *sql.DB
	wa       *webauthn.WebAuthn
	rpID     string
	origin   string
	enabled  func() bool
	loadUser LoadUserFunc
	audit    AuditFunc
	Clock    func() int64
}

// NewStore builds the service for one relying party. enabled mirrors
// login_security.passkey_enabled(); a nil enabled means always on.
func NewStore(db *sql.DB, baseURL string, enabled func() bool, loadUser LoadUserFunc, audit AuditFunc) (*Store, error) {
	rpID, origin, err := parseRP(baseURL)
	if err != nil {
		return nil, err
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "OpenWises",
		RPOrigins:     []string{origin},
	})
	if err != nil {
		return nil, err
	}
	return &Store{
		db: db, wa: wa, rpID: rpID, origin: origin,
		enabled: enabled, loadUser: loadUser, audit: audit,
		Clock: func() int64 { return time.Now().Unix() },
	}, nil
}

func parseRP(baseURL string) (string, string, error) {
	// Mirrors passkeys.rp(): a fixed HTTPS site address; the RP id is
	// the hostname and the origin is scheme + netloc.
	if !strings.HasPrefix(baseURL, "https://") {
		return "", "", userError("Passkey 需要固定 HTTPS 站点地址")
	}
	rest := strings.TrimPrefix(baseURL, "https://")
	netloc := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		netloc = rest[:i]
	}
	if netloc == "" || strings.Contains(netloc, "@") {
		return "", "", userError("Passkey 需要固定 HTTPS 站点地址")
	}
	host := netloc
	if h, _, ok := strings.Cut(netloc, ":"); ok {
		host = h
	}
	return host, "https://" + netloc, nil
}

func b64url(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// EnsureSchema applies the Python schema() DDL.
func (s *Store) EnsureSchema() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS user_passkeys (
  credential_id BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, name TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS passkey_challenges (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, binding TEXT NOT NULL,
  user_id INTEGER, challenge BLOB NOT NULL, expires_at INTEGER NOT NULL);`)
	return err
}

func (s *Store) require() error {
	if s.enabled != nil && !s.enabled() {
		return userError("管理员已关闭用户 Passkey 登录 / User Passkey is disabled")
	}
	return nil
}

func binding(csrf string) (string, error) {
	if len(csrf) < 16 {
		return "", userError("登录请求已失效")
	}
	sum := sha256.Sum256([]byte(csrf))
	return hex.EncodeToString(sum[:]), nil
}

// Listed mirrors passkeys.listed.
func (s *Store) Listed(uid int64) ([]ListedKey, error) {
	if err := s.EnsureSchema(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT hex(credential_id),name,created_at FROM user_passkeys WHERE user_id=? ORDER BY created_at`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ListedKey{}
	for rows.Next() {
		var k ListedKey
		if err := rows.Scan(&k.ID, &k.Name, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) credentialsOf(uid int64) ([]webauthn.Credential, error) {
	rows, err := s.db.Query(`SELECT credential_id,public_key,sign_count FROM user_passkeys WHERE user_id=?`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var id, pub []byte
		var count int64
		if err := rows.Scan(&id, &pub, &count); err != nil {
			return nil, err
		}
		out = append(out, webauthn.Credential{
			ID:        id,
			PublicKey: pub,
			Authenticator: webauthn.Authenticator{
				SignCount: uint32(count),
			},
		})
	}
	return out, rows.Err()
}

type waUser struct {
	user  *User
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte          { return []byte(fmt.Sprintf("user:%d", u.user.ID)) }
func (u *waUser) WebAuthnName() string        { return u.user.Username }
func (u *waUser) WebAuthnDisplayName() string { return u.user.Username }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

// Begin mirrors passkeys.options: it stores a challenge bound to the
// CSRF digest and returns the ceremony id plus the options document
// in the shape the Python options_to_json produces.
func (s *Store) Begin(kind, csrf string, user *User) (string, []byte, error) {
	if err := s.require(); err != nil {
		return "", nil, err
	}
	if kind != "register" && kind != "login" || (kind == "register" && user == nil) {
		return "", nil, userError("操作无效")
	}
	bind, err := binding(csrf)
	if err != nil {
		return "", nil, err
	}
	if err := s.EnsureSchema(); err != nil {
		return "", nil, err
	}
	now := s.Clock()
	tx, err := s.db.Begin()
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM passkey_challenges WHERE expires_at<=?`, now); err != nil {
		return "", nil, err
	}
	var outstanding int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM passkey_challenges`).Scan(&outstanding); err != nil {
		return "", nil, err
	}
	if outstanding >= 1024 {
		return "", nil, userError("请稍后再试")
	}
	var uidArg any
	var session webauthn.SessionData
	var optionsJSON []byte
	if kind == "register" {
		uidArg = user.ID
		existing, err := s.credentialsOf(user.ID)
		if err != nil {
			return "", nil, err
		}
		if len(existing) >= 10 {
			return "", nil, userError("最多绑定 10 个 Passkey")
		}
		exclusions := make([]protocol.CredentialDescriptor, 0, len(existing))
		for _, c := range existing {
			exclusions = append(exclusions, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: c.ID,
			})
		}
		creation, sess, err := s.wa.BeginRegistration(&waUser{user: user, creds: existing},
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey:        protocol.ResidentKeyRequirementRequired,
				RequireResidentKey: protocol.ResidentKeyRequired(),
				UserVerification:   protocol.VerificationRequired,
			}),
			webauthn.WithExclusions(exclusions),
		)
		if err != nil {
			return "", nil, err
		}
		session = *sess
		optionsJSON, err = unwrapOptions(creation)
		if err != nil {
			return "", nil, err
		}
	} else {
		assertion, sess, err := s.wa.BeginDiscoverableLogin(
			webauthn.WithUserVerification(protocol.VerificationRequired),
		)
		if err != nil {
			return "", nil, err
		}
		session = *sess
		optionsJSON, err = unwrapOptions(assertion)
		if err != nil {
			return "", nil, err
		}
	}
	ident := randomIdent()
	rawSession, err := json.Marshal(session)
	if err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(`INSERT INTO passkey_challenges VALUES(?,?,?,?,?,?)`,
		ident, kind, bind, uidArg, rawSession, now+300); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	return ident, optionsJSON, nil
}

// unwrapOptions extracts the publicKey member so the returned
// document matches Python's options_to_json shape.
func unwrapOptions(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		PublicKey json.RawMessage `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, err
	}
	if wrapped.PublicKey == nil {
		return raw, nil
	}
	return wrapped.PublicKey, nil
}

func randomIdent() string { return b64url(24) }

func (s *Store) consume(ident, kind, csrf string, uid *int64) (webauthn.SessionData, error) {
	bind, err := binding(csrf)
	if err != nil {
		return webauthn.SessionData{}, userError("Passkey 请求已失效，请重新开始")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return webauthn.SessionData{}, err
	}
	defer tx.Rollback()
	var gotKind, gotBind string
	var gotUID sql.NullInt64
	var raw []byte
	var expires int64
	err = tx.QueryRow(`SELECT kind,binding,user_id,challenge,expires_at FROM passkey_challenges WHERE id=?`, ident).
		Scan(&gotKind, &gotBind, &gotUID, &raw, &expires)
	if err != nil || gotKind != kind || gotBind != bind || expires <= s.Clock() ||
		(uid == nil && gotUID.Valid) || (uid != nil && (!gotUID.Valid || gotUID.Int64 != *uid)) {
		return webauthn.SessionData{}, userError("Passkey 请求已失效，请重新开始")
	}
	if _, err := tx.Exec(`DELETE FROM passkey_challenges WHERE id=?`, ident); err != nil {
		return webauthn.SessionData{}, err
	}
	if err := tx.Commit(); err != nil {
		return webauthn.SessionData{}, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(raw, &session); err != nil {
		return webauthn.SessionData{}, userError("Passkey 请求已失效，请重新开始")
	}
	return session, nil
}

// Register mirrors passkeys.register.
func (s *Store) Register(ident, csrf string, user *User, name string, r *http.Request) error {
	if err := s.require(); err != nil {
		return err
	}
	session, err := s.consume(ident, "register", csrf, &user.ID)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 80 {
		name = string([]rune(name)[:80])
	}
	for _, c := range name {
		if c < 32 {
			return userError("名称无效")
		}
	}
	existing, err := s.credentialsOf(user.ID)
	if err != nil {
		return err
	}
	credential, err := s.wa.FinishRegistration(&waUser{user: user, creds: existing}, session, r)
	if err != nil {
		return userError("Passkey 绑定验证失败，请重试")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_passkeys WHERE user_id=?`, user.ID).Scan(&count); err != nil {
		return err
	}
	if count >= 10 {
		return userError("最多绑定 10 个 Passkey")
	}
	var dup int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_passkeys WHERE credential_id=?`, credential.ID).Scan(&dup); err != nil {
		return err
	}
	if dup > 0 {
		return userError("此 Passkey 已绑定")
	}
	if _, err := tx.Exec(`INSERT INTO user_passkeys VALUES(?,?,?,?,?,?)`,
		credential.ID, user.ID, credential.PublicKey,
		int64(credential.Authenticator.SignCount), name, s.Clock()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.audit != nil {
		s.audit(user.Username, "passkey.register", fmt.Sprintf("%d", user.ID), "public credential registered; no secrets")
	}
	return nil
}

// Authenticate mirrors passkeys.authenticate, including the
// sign-count compare-and-swap that rejects cloned authenticators.
func (s *Store) Authenticate(ident, csrf string, r *http.Request) (*User, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	session, err := s.consume(ident, "login", csrf, nil)
	if err != nil {
		return nil, err
	}
	var (
		resolved *User
		stored   webauthn.Credential
	)
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		var pub []byte
		var count int64
		var ownerID int64
		err := s.db.QueryRow(`SELECT user_id,public_key,sign_count FROM user_passkeys WHERE credential_id=?`, rawID).
			Scan(&ownerID, &pub, &count)
		if err != nil {
			return nil, fmt.Errorf("unknown credential")
		}
		user, err := s.loadUser(ownerID)
		if err != nil || user == nil || user.Status == "invited" || !user.HasPassword ||
			string(userHandle) != fmt.Sprintf("user:%d", user.ID) {
			return nil, fmt.Errorf("user not eligible")
		}
		resolved = user
		stored = webauthn.Credential{
			ID:        rawID,
			PublicKey: pub,
			Authenticator: webauthn.Authenticator{
				SignCount: uint32(count),
			},
		}
		return &waUser{user: user, creds: []webauthn.Credential{stored}}, nil
	}
	credential, err := s.wa.FinishDiscoverableLogin(handler, session, r)
	if err != nil || resolved == nil {
		return nil, userError("Passkey 登录验证失败，请重试或使用其他方式")
	}
	res, err := s.db.Exec(`UPDATE user_passkeys SET sign_count=? WHERE credential_id=? AND sign_count=?`,
		int64(credential.Authenticator.SignCount), credential.ID, int64(stored.Authenticator.SignCount))
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil || affected != 1 {
		return nil, userError("Passkey 登录验证失败，请重试或使用其他方式")
	}
	return resolved, nil
}

// Remove mirrors passkeys.remove.
func (s *Store) Remove(uid int64, hexID string) error {
	credentialID, err := hex.DecodeString(hexID)
	if err != nil {
		return userError("Passkey 不存在")
	}
	if err := s.EnsureSchema(); err != nil {
		return err
	}
	res, err := s.db.Exec(`DELETE FROM user_passkeys WHERE user_id=? AND credential_id=?`, uid, credentialID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil || affected != 1 {
		return userError("Passkey 不存在")
	}
	return nil
}
