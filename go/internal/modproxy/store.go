package modproxy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"

	_ "modernc.org/sqlite" // SQLite driver ("sqlite")
)

// Cipher is app.crypto: AES-GCM over the platform master key with
// associated data "gateway-key"; blob = nonce(12) || ciphertext+tag.
type Cipher interface {
	Encrypt(plain string) ([]byte, error)
	Decrypt(blob []byte) (string, error)
}

var errCrypto = errors.New("modproxy: crypto failure")

// AESGCM is the app.crypto implementation.
type AESGCM struct{ aead cipher.AEAD }

// NewAESGCM accepts a 16/24/32-byte key (the platform writes 32).
func NewAESGCM(key []byte) (*AESGCM, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, errCrypto
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, errCrypto
	}
	return &AESGCM{aead: g}, nil
}

// LoadMasterKey reads <PLATFORM_CONFIG_DIR>/master.key. Unlike the source's
// secret_file it never creates a missing key: a fresh random key would make
// every stored secret undecryptable, so a missing key fails closed.
func LoadMasterKey(path string) (*AESGCM, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("modproxy: master key unavailable")
	}
	return NewAESGCM(key)
}

var aad = []byte("gateway-key")

// Encrypt is crypto.encrypt (plain.encode(): a lone surrogate fails).
func (c *AESGCM) Encrypt(plain string) ([]byte, error) {
	if !utf8.ValidString(plain) {
		return nil, errCrypto
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errCrypto
	}
	return c.aead.Seal(nonce, nonce, []byte(plain), aad), nil
}

// Decrypt is crypto.decrypt (strict UTF-8 decode of the plaintext).
func (c *AESGCM) Decrypt(blob []byte) (string, error) {
	if len(blob) < 12 {
		return "", errCrypto
	}
	pt, err := c.aead.Open(nil, blob[:12], blob[12:], aad)
	if err != nil || !utf8.Valid(pt) {
		return "", errCrypto
	}
	return string(pt), nil
}

// OpenPlatformDB opens the platform database with the source connection
// settings (timeout=30, foreign_keys, WAL).
func OpenPlatformDB(path string) (*sql.DB, error) {
	return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)")
}

// ModerationSchema is modproxy._SCHEMA.
const ModerationSchema = `
CREATE TABLE IF NOT EXISTS moderation_events (
    id INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL,
    user_id INTEGER,
    key_fp TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL,
    categories TEXT NOT NULL DEFAULT '',
    rules TEXT NOT NULL DEFAULT '',
    blocked INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT ''
);
`

// KV is db.kv_get over the platform kv_store (values encrypted).
type KV struct {
	DB     *sql.DB
	Cipher Cipher
}

// Get is kv_get: (value, true) or ("", false) when missing or not
// decryptable; a database failure is an error (the source raises).
func (k KV) Get(ctx context.Context, key string) (string, bool, error) {
	var v any
	err := k.DB.QueryRowContext(ctx, "SELECT value FROM kv_store WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if s, ok := v.(string); ok && !utf8.ValidString(s) {
		return "", false, errors.New("modproxy: kv text not UTF-8")
	}
	blob, ok := v.([]byte)
	if !ok || k.Cipher == nil {
		return "", false, nil // decrypt(str) raises -> None
	}
	s, err := k.Cipher.Decrypt(blob)
	if err != nil {
		return "", false, nil
	}
	return s, true, nil
}

// Set is kv_set.
func (k KV) Set(ctx context.Context, key, value string, now int64) error {
	enc, err := k.Cipher.Encrypt(value)
	if err != nil {
		return err
	}
	_, err = k.DB.ExecContext(ctx, "INSERT INTO kv_store (key, value, updated_at) VALUES (?,?,?)"+
		" ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", key, enc, now)
	return err
}
