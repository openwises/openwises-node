package configchannel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"openwises/platform/internal/adminpages"
)

// Server is ConfigurationServer: it owns the socket file inside a
// private runtime directory and answers one request per
// connection from the allowed peer UID only. Failures are
// reported as a bare {"ok":false} — submitted values, secrets and
// exception details are never reflected.
type Server struct {
	ln               net.Listener
	path             string
	accounts         DispatchAccounts
	business         *adminpages.BusinessReader
	businessAccounts adminpages.AccountsPort
	allowedUID       int
	operator         OperatorPort // nil unless built by NewServerWithOperator
}

// NewServer validates the runtime directory and binds the socket
// (mode 0660), exactly as the Python constructor does.
func NewServer(path string, accounts DispatchAccounts, business *adminpages.BusinessReader, businessAccounts adminpages.AccountsPort, allowedUID int) (*Server, error) {
	parent := filepath.Dir(path)
	if info, err := os.Lstat(parent); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil, runtimeErr("Private runtime directory required")
	}
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o007 != 0 {
		return nil, runtimeErr("Private runtime directory required")
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, runtimeErr("Configuration socket already exists")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return &Server{
		ln: ln, path: path, accounts: accounts, business: business,
		businessAccounts: businessAccounts, allowedUID: allowedUID,
	}, nil
}

// NewServerWithOperator is NewServer plus an explicit operator port.
// The port must serve exactly accounts; it is checked before any
// socket is created. NewServer itself is unchanged and carries none.
func NewServerWithOperator(path string, accounts DispatchAccounts, business *adminpages.BusinessReader, businessAccounts adminpages.AccountsPort, allowedUID int, operator OperatorPort) (*Server, error) {
	if operator == nil || accounts == nil || !operator.ServesAccounts(accounts) {
		return nil, runtimeErr("Operator port must serve the configuration accounts")
	}
	s, err := NewServer(path, accounts, business, businessAccounts, allowedUID)
	if err != nil {
		return nil, err
	}
	s.operator = operator
	return s, nil
}

// Serve accepts connections until Close; each connection is
// handled on its own goroutine (Python's socketserver default is
// serial, but requests are independent and idempotent-free reads
// and writes already serialize on the store).
func (s *Server) Serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

// Close stops listening and unlinks the socket file.
func (s *Server) Close() error {
	err := s.ln.Close()
	_ = os.Remove(s.path)
	return err
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	result, err := s.serve(conn)
	if err != nil {
		// A failure can be answered before the request was read
		// (the peer UID check runs first). Closing straight away
		// would race the client, which writes its request only
		// after verifying our UID: its write then fails with EPIPE
		// (or its read with ECONNRESET) and the {"ok":false} reply
		// is lost. Half-close after replying and discard what the
		// peer still sends (bounded by MaxMessage and the deadline)
		// until it hangs up. The discarded bytes are never parsed.
		defer finishRejected(conn)
		if result, ok := managementFailureMessage(err); ok {
			_ = sendMessage(conn, result)
			return
		}
		var queueConflict *adminpages.NodeQueueConflict
		if errors.As(err, &queueConflict) {
			_ = sendMessage(conn, map[string]any{"ok": false, "error": "queue_changed"})
			return
		}
		var accountConflict *adminpages.AccountStatusConflict
		if errors.As(err, &accountConflict) {
			_ = sendMessage(conn, map[string]any{"ok": false, "error": "account_changed"})
			return
		}
		var conflict *adminpages.DirectoryConflict
		if errors.As(err, &conflict) {
			_ = sendMessage(conn, map[string]any{"ok": false, "error": "directory_changed"})
			return
		}
		// Issue #18 S2: only the auth.save marker (built in Dispatch
		// after the shape/actor/field/type checks, around a known
		// source code) is published, as exactly three keys. No
		// err.Error, message or detail ever crosses.
		var rejected *authSaveRejection
		if errors.As(err, &rejected) {
			if name, ok := rejected.code.Name(); ok {
				_ = sendMessage(conn, map[string]any{"ok": false, "error": adminpages.AuthSettingsInvalidWireError, "code": name})
				return
			}
		}
		_ = sendMessage(conn, map[string]any{"ok": false})
		return
	}
	_ = sendMessage(conn, map[string]any{"ok": true, "result": result})
}

// finishRejected half-closes conn and drains at most one frame
// from the peer so the failure reply is read before the close.
func finishRejected(conn net.Conn) {
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, MaxMessage+1))
}

func (s *Server) serve(conn net.Conn) (map[string]any, error) {
	uid, err := peerUID(conn)
	if err != nil {
		return nil, err
	}
	if uid != s.allowedUID {
		return nil, permissionErr("Unauthorized peer")
	}
	request, err := receiveMessage(bufio.NewReaderSize(conn, 4096))
	if err != nil {
		return nil, err
	}
	return DispatchWithOperator(context.Background(), s.accounts, s.business, s.businessAccounts, s.operator, request)
}
