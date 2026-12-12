//go:build linux

package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"openwises/platform/internal/ide"
)

var (
	ErrAccountRestoreBinding    = errors.New("account restoration: current eligible account, key or OS binding changed")
	ErrAccountRestoreMissing    = errors.New("account restoration: existing OS account required; account creation is not supported")
	ErrAccountRestorePermission = errors.New("account restoration: existing root execution permission required")
	ErrAccountRestorePartial    = errors.New("account restoration: an operation failed or is unconfirmed; inspect before another attempt")
	ErrAccountPublicKey         = errors.New("account restoration: valid public SSH key data required")
)

const maxRestorePublicKey = 64 * 1024

var restorePublicKeyPattern = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,}( [^\r\n]{0,200})?$`)

// cleanRestorePublicKey ports users.clean_pubkey's structural/base64/length
// checks, not a new cryptographic key approval. 64KiB is an explicit I/O bound.
func cleanRestorePublicKey(text string) (string, error) {
	if !utf8.ValidString(text) || len(text) > maxRestorePublicKey {
		return "", ErrAccountPublicKey
	}
	key := strings.Join(strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }), " ")
	if key == "" {
		return "", nil
	}
	if len(key) >= maxRestorePublicKey {
		return "", ErrAccountPublicKey
	}
	if strings.Contains(key, "PRIVATE KEY") || strings.Contains(key, "BEGIN OPENSSH") || strings.Contains(key, "BEGIN RSA PRIVATE") || !restorePublicKeyPattern.MatchString(key) {
		return "", ErrAccountPublicKey
	}
	fields := strings.Fields(key)
	raw, e := base64.StdEncoding.DecodeString(fields[1])
	if e != nil {
		return "", ErrAccountPublicKey
	}
	minimum := 40
	switch fields[0] {
	case "ssh-ed25519":
		minimum = 51
	case "ssh-rsa":
		minimum = 100
	case "ecdsa-sha2-nistp256":
		minimum = 60
	case "ecdsa-sha2-nistp384":
		minimum = 80
	case "ecdsa-sha2-nistp521":
		minimum = 100
	}
	if strings.HasPrefix(fields[0], "sk-") {
		minimum = 51
	}
	if len(raw) < minimum || (fields[0] == "ssh-ed25519" && len(raw) != 51) {
		return "", ErrAccountPublicKey
	}
	return key, nil
}

type restoreAccountBinding struct {
	id                      int64
	name, status            string
	expiry                  int64
	plan                    sql.NullInt64
	userSSH, planSSH        bool
	gatewayID, storedPubkey string
}

// AccountRestorer shares the concrete AccountLocker dependencies and per-user
// lock. It restores only an existing qualified OS account; it does not restore
// gateway keys, mark SQL active, start IDE, deliver hooks/mail or authorize HTTP.
type AccountRestorer struct {
	accounts *AccountLocker
	now      func() time.Time
}

func NewAccountRestorer(accounts *AccountLocker, now func() time.Time) *AccountRestorer {
	return &AccountRestorer{accounts: accounts, now: now}
}
func (*AccountRestorer) String() string     { return "OpenWisesAccountRestorer(server_dependencies)" }
func (r *AccountRestorer) GoString() string { return r.String() }
func (r *AccountRestorer) at() int64 {
	if r.now != nil {
		return r.now().Unix()
	}
	return time.Now().Unix()
}

type AccountRestoreResult struct {
	UserID                                                  int64
	UnlockAttempted, UnlockCommandSucceeded                 bool
	PasswordResetAttempted, PasswordResetCommandSucceeded   bool
	KeyWriteAttempted, KeyInstalled, KeyChanged, KeySkipped bool
	Complete, OutcomeUnknown                                bool
}

func (AccountRestoreResult) String() string     { return "OpenWisesAccountRestoreResult(metadata)" }
func (v AccountRestoreResult) GoString() string { return v.String() }
func (r *AccountRestorer) binding(ctx context.Context, id int64, name string, installOnly bool) (restoreAccountBinding, error) {
	var b restoreAccountBinding
	if r == nil || r.accounts == nil || r.accounts.db == nil || r.accounts.runner == nil || r.accounts.lookup == nil || r.accounts.effectiveUID == nil || id <= 0 {
		return b, ErrUnavailable
	}
	if _, e := ide.SystemUsername(name); e != nil {
		return b, ErrAccountRestoreBinding
	}
	var expiry sql.NullInt64
	var key sql.NullString
	e := r.accounts.db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,u.plan_id,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,u.ssh_pubkey FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id LEFT JOIN main.gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).Scan(&b.id, &b.name, &b.status, &expiry, &b.plan, &b.userSSH, &b.planSSH, &key, &b.storedPubkey)
	if e != nil || b.id != id || b.name != name || !expiry.Valid || expiry.Int64 <= r.at() || (!b.userSSH && !b.planSSH) || !key.Valid || strings.TrimSpace(key.String) == "" || (b.status != "active" && b.status != "suspended" && b.status != "expired") || (installOnly && b.status != "active") {
		return b, ErrAccountRestoreBinding
	}
	b.expiry = expiry.Int64
	b.gatewayID = key.String
	return b, nil
}
func (r *AccountRestorer) fresh(ctx context.Context, b restoreAccountBinding, v lockAccount, home *os.File, installOnly bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if r.accounts.effectiveUID() != 0 {
		return ErrAccountRestorePermission
	}
	current, e := r.binding(ctx, b.id, b.name, installOnly)
	if e != nil || current != b {
		return ErrAccountRestoreBinding
	}
	found, e := r.accounts.lookup(v.name)
	if e != nil || found != v {
		return ErrAccountRestoreBinding
	}
	again, e := lockAccountHome(found)
	if e != nil {
		return ErrAccountRestoreBinding
	}
	defer again.Close()
	before, e := home.Stat()
	if e != nil {
		return ErrAccountRestoreBinding
	}
	after, e := again.Stat()
	if e != nil || !os.SameFile(before, after) {
		return ErrAccountRestoreBinding
	}
	return nil
}

// UnlockUser reads the authoritative stored public key. An empty stored key
// retains source behavior: unlock/reset only, without inventing a new SSH key.
func (r *AccountRestorer) UnlockUser(ctx context.Context, id int64, name string) (AccountRestoreResult, error) {
	return r.restore(ctx, id, name, "", false)
}

// InstallPubkey ports the install-before-DB-save helper. The NEW public key is
// data from the already-authorized own-account caller, not caller authority.
// This method never updates DB/audit; that caller must persist only after success.
func (r *AccountRestorer) InstallPubkey(ctx context.Context, id int64, name, newPubkey string) (AccountRestoreResult, error) {
	return r.restore(ctx, id, name, newPubkey, true)
}
func (r *AccountRestorer) restore(ctx context.Context, id int64, name, pubkey string, installOnly bool) (AccountRestoreResult, error) {
	result := AccountRestoreResult{UserID: id}
	b, e := r.binding(ctx, id, name, installOnly)
	if e != nil {
		return result, e
	}
	a := r.accounts
	entry, _ := a.locks.LoadOrStore(id, &sync.Mutex{})
	mu := entry.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	b, e = r.binding(ctx, id, name, installOnly)
	if e != nil {
		return result, e
	}
	if !installOnly {
		pubkey = b.storedPubkey
	}
	key, e := cleanRestorePublicKey(pubkey)
	if e != nil || (installOnly && key == "") {
		return result, ErrAccountPublicKey
	}
	sys, _ := ide.SystemUsername(name)
	v, e := a.lookup(sys)
	if e != nil {
		return result, ErrAccountRestoreMissing
	}
	if v.name != sys || v.uid <= 0 || v.gid < 0 {
		return result, ErrAccountRestoreBinding
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountRestorePermission
	}
	home, e := lockAccountHome(v)
	if e != nil {
		return result, ErrAccountRestoreBinding
	}
	defer home.Close()
	if e = r.fresh(ctx, b, v, home, installOnly); e != nil {
		return result, e
	}
	failed := false
	if !installOnly {
		result.UnlockAttempted = true
		callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, e = a.runner.Run(callCtx, "/usr/sbin/usermod", "--expiredate", "", sys)
		cancel()
		if e != nil {
			failed = true
			result.OutcomeUnknown = true
		} else {
			result.UnlockCommandSucceeded = true
		}
		if e = r.fresh(ctx, b, v, home, installOnly); e != nil {
			return result, e
		}
		result.PasswordResetAttempted = true
		callCtx, cancel = context.WithTimeout(ctx, 30*time.Second)
		_, e = a.runner.Run(callCtx, "/usr/sbin/usermod", "-p", "*", sys)
		cancel()
		if e != nil {
			failed = true
			result.OutcomeUnknown = true
		} else {
			result.PasswordResetCommandSucceeded = true
		}
		if e = r.fresh(ctx, b, v, home, installOnly); e != nil {
			return result, e
		}
	}
	if key != "" {
		result.KeyWriteAttempted = true
		result.KeyChanged, result.KeyInstalled, e = r.writePublicKey(ctx, b, v, home, key, installOnly)
		if e != nil {
			result.OutcomeUnknown = true
			return result, e
		}
	} else {
		result.KeySkipped = true
	}
	if e = r.fresh(ctx, b, v, home, installOnly); e != nil {
		return result, e
	}
	result.Complete = !failed
	if failed {
		return result, ErrAccountRestorePartial
	}
	return result, nil
}
func restoreKeyDir(home *os.File, v lockAccount) (*os.File, error) {
	created := false
	if e := syscall.Mkdirat(int(home.Fd()), ".ssh", 0700); e == nil {
		created = true
	} else if e != syscall.EEXIST {
		return nil, ErrAccountRestorePartial
	}
	fd, e := syscall.Openat(int(home.Fd()), ".ssh", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrAccountRestorePartial
	}
	d := os.NewFile(uintptr(fd), "restored-account-ssh-directory")
	if created {
		if e = d.Chown(v.uid, v.gid); e != nil {
			d.Close()
			return nil, ErrAccountRestorePartial
		}
		if e = home.Sync(); e != nil {
			d.Close()
			return nil, ErrAccountRestorePartial
		}
	}
	info, e := d.Stat()
	if e != nil {
		d.Close()
		return nil, ErrAccountRestorePartial
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(s.Uid) != v.uid || int(s.Gid) != v.gid || info.Mode().Perm() != 0700 {
		d.Close()
		return nil, ErrAccountRestorePartial
	}
	return d, nil
}
func readRestoreKey(d *os.File, v lockAccount) ([]byte, *unix.Stat_t, error) {
	fd, e := syscall.Openat(int(d.Fd()), "authorized_keys", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == syscall.ENOENT {
		return nil, nil, nil
	}
	if e != nil {
		return nil, nil, ErrAccountRestorePartial
	}
	f := os.NewFile(uintptr(fd), "existing-authorized-public-key")
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != v.uid || int(st.Gid) != v.gid || st.Mode&0777 != 0600 || st.Size > maxRestorePublicKey {
		return nil, nil, ErrAccountRestorePartial
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxRestorePublicKey+1))
	if e != nil || len(raw) > maxRestorePublicKey {
		return nil, nil, ErrAccountRestorePartial
	}
	var after unix.Stat_t
	if e = unix.Fstat(fd, &after); e != nil || !restoreKeySame(&st, &after) {
		return nil, nil, ErrAccountRestorePartial
	}
	return raw, &st, nil
}
func restoreKeySame(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Uid == b.Uid && a.Gid == b.Gid && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func (r *AccountRestorer) writePublicKey(ctx context.Context, b restoreAccountBinding, v lockAccount, home *os.File, key string, installOnly bool) (bool, bool, error) {
	d, e := restoreKeyDir(home, v)
	if e != nil {
		return false, false, e
	}
	defer d.Close()
	before, st, e := readRestoreKey(d, v)
	if e != nil {
		return false, false, e
	}
	target := []byte(key + "\n")
	if bytes.Equal(before, target) {
		return false, true, nil
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return false, false, ErrAccountRestorePartial
	}
	temp := ".openwises-ssh-key-" + hex.EncodeToString(nonce[:])
	fd, e := syscall.Openat(int(d.Fd()), temp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return false, false, ErrAccountRestorePartial
	}
	f := os.NewFile(uintptr(fd), "new-authorized-public-key")
	defer f.Close()
	defer syscall.Unlinkat(int(d.Fd()), temp)
	if e = f.Chown(v.uid, v.gid); e != nil {
		return false, false, ErrAccountRestorePartial
	}
	if _, e = f.Write(target); e != nil {
		return false, false, ErrAccountRestorePartial
	}
	if e = f.Sync(); e != nil {
		return false, false, ErrAccountRestorePartial
	}
	if e = r.fresh(ctx, b, v, home, installOnly); e != nil {
		return false, false, e
	}
	var current unix.Stat_t
	e = unix.Fstatat(int(d.Fd()), "authorized_keys", &current, unix.AT_SYMLINK_NOFOLLOW)
	if (st == nil && e != unix.ENOENT) || (st != nil && (e != nil || !restoreKeySame(st, &current))) {
		return false, false, ErrAccountRestorePartial
	}
	if e = unix.Renameat(int(d.Fd()), temp, int(d.Fd()), "authorized_keys"); e != nil {
		return false, false, ErrAccountRestorePartial
	}
	if e = d.Sync(); e != nil {
		return true, false, ErrAccountRestorePartial
	}
	after, _, e := readRestoreKey(d, v)
	if e != nil || !bytes.Equal(after, target) {
		return true, false, ErrAccountRestorePartial
	}
	fd, e = syscall.Openat(int(home.Fd()), ".ssh", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return true, false, ErrAccountRestorePartial
	}
	actual := os.NewFile(uintptr(fd), "current-ssh-directory")
	defer actual.Close()
	original, e := d.Stat()
	if e != nil {
		return true, false, ErrAccountRestorePartial
	}
	now, e := actual.Stat()
	if e != nil || !os.SameFile(original, now) {
		return true, false, ErrAccountRestorePartial
	}
	return true, true, nil
}
