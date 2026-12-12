package relay

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/websocket"
)

// Opener is the node's channel check: it gets the link parameters and returns
// the dialled local sshd, or an HTTP status for the refusal.
type Opener func(get func(string) string) (net.Conn, int)

// DialLeg connects one leg from a node to a relay ("wss://host/leg").
func DialLeg(relayURL, node, ticket string, tlsCfg *tls.Config) (*websocket.Conn, error) {
	u, err := url.Parse(relayURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("node", node)
	q.Set("ticket", ticket)
	u.RawQuery = q.Encode()
	origin := "https://" + u.Host
	cfg, err := websocket.NewConfig(u.String(), origin)
	if err != nil {
		return nil, err
	}
	cfg.TlsConfig = tlsCfg
	cfg.Dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return websocket.DialConfig(cfg)
}

// ServeLeg answers pings until the relay opens a session on this leg, then
// runs it to the end. It returns when the leg is used up or broken; the
// caller dials a new one.
func ServeLeg(ws *websocket.Conn, open Opener) error {
	defer ws.Close()
	for {
		var c Ctrl
		if err := websocket.JSON.Receive(ws, &c); err != nil {
			return err
		}
		switch c.T {
		case "ping":
			if err := websocket.JSON.Send(ws, Ctrl{T: "pong", ID: c.ID}); err != nil {
				return err
			}
		case "open":
			q, err := url.ParseQuery(c.Q)
			if err != nil {
				_ = websocket.JSON.Send(ws, Ctrl{T: "refused", Status: 400})
				return nil
			}
			backend, status := open(q.Get)
			if backend == nil {
				_ = websocket.JSON.Send(ws, Ctrl{T: "refused", Status: status})
				return nil
			}
			defer backend.Close()
			if err := websocket.JSON.Send(ws, Ctrl{T: "opened"}); err != nil {
				return err
			}
			ws.PayloadType = websocket.BinaryFrame
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(backend, ws); done <- struct{}{} }()
			go func() { _, _ = io.Copy(ws, backend); done <- struct{}{} }()
			<-done
			return nil
		default:
			return nil
		}
	}
}

// KeepLeg keeps one idle leg to a relay until ctx ends: dial with the
// current ticket (ticket() is read at every dial, so a refreshed ticket
// never restarts anything), serve it, dial again. Cancelling ctx closes an
// IDLE leg; a leg that already carries a session is detached first and runs
// to its natural end (a ticket refresh or relay list change never cuts a
// user's terminal).
func KeepLeg(ctx context.Context, relayURL, node string, ticket func() string, open Opener) {
	backoff := time.Second
	for ctx.Err() == nil {
		ws, err := DialLeg(relayURL, node, ticket(), nil)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		stop := context.AfterFunc(ctx, func() { ws.Close() })
		used := make(chan struct{})
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			_ = ServeLeg(ws, func(get func(string) string) (net.Conn, int) {
				if !stop() {
					return nil, 503 // cancelled while the open arrived: no new session
				}
				close(used) // the session runs on; a fresh idle leg is dialled now
				return open(get)
			})
			stop()
		}()
		select {
		case <-used: // keep one idle leg parked while sessions run
		case <-ended:
		case <-ctx.Done():
			return
		}
	}
}
