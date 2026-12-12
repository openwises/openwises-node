package relay

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
)

// screenBytes is what the test sshd prints when a command starts (a TUI
// first screen), before it echoes each input line back.
const screenBytes = 48 << 10

// interactiveSSHD is a real SSH server (no auth): every exec/shell prints a
// first screen and then answers each line with "ack <line>".
func interactiveSSHD(t *testing.T) string {
	_, hk, _ := ed25519.GenerateKey(nil)
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range rq {
							_ = r.Reply(true, nil)
							if r.Type != "exec" && r.Type != "shell" {
								continue
							}
							go func() {
								_, _ = ch.Write(make([]byte, screenBytes))
								br := bufio.NewReader(ch)
								for {
									l, err := br.ReadString('\n')
									if err != nil {
										return
									}
									_, _ = fmt.Fprintf(ch, "ack %s", l)
								}
							}()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// within runs f and fails the test when it takes longer than d.
func within(t *testing.T, d time.Duration, what string, f func() error) bool {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("%s: %v", what, err)
			return false
		}
		return true
	case <-time.After(d):
		t.Errorf("%s: stalled (no answer within %v)", what, d)
		return false
	}
}

// TestRelayInteractiveSessionsStayLive is the Desktop pattern on a relayed
// node (live gate 0.3.32, every channel forced through the relay): one pooled
// SSH connection plus fresh ones for terminals and probes, ALL open at the
// same time, each printing a first screen and then answering small keystroke
// writes, under the production per-session limit (2048 KiB/s) and with the
// node's two KeepLeg loops (instanceweb.LegsPerRelay). Every connection must
// open, show its first screen and echo each line promptly. With a node whose
// legs are not refilled while a session runs (node 1.0.18 KeepLeg) the third
// concurrent connection finds no leg and that terminal never gets output.
func TestRelayInteractiveSessionsStayLive(t *testing.T) {
	const legs, conns, keys = 2, 5, 8
	r := newRig(t, Config{SessionBytesPerSec: 2048 * 1024, OpenWait: time.Second, PingEvery: 200 * time.Millisecond})
	r.node.sshd = interactiveSSHD(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tk := func() string { return r.ticket("n1", "r-test", time.Now().Add(time.Hour)) }
	for i := 0; i < legs; i++ {
		go KeepLeg(ctx, r.wsURL+"/leg", "n1", tk, r.node.open)
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.srv.IdleLegs("n1") < legs && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// Open every connection and keep it open (the Desktop pool and
	// terminals live for the whole session).
	clients := make([]*ssh.Client, conns)
	defer func() {
		for _, c := range clients {
			if c != nil {
				c.Close()
			}
		}
	}()
	for k := range clients {
		var c *ssh.Client
		ok := within(t, 5*time.Second, fmt.Sprintf("connection %d: relay open + SSH login", k+1), func() error {
			ws, err := r.client("n1", link(fmt.Sprintf("live%d", k), "good"))
			if err != nil {
				return err
			}
			ws.PayloadType = websocket.BinaryFrame
			sc, chans, reqs, err := ssh.NewClientConn(ws, "node", &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if err != nil {
				ws.Close()
				return err
			}
			c = ssh.NewClient(sc, chans, reqs)
			return nil
		})
		if !ok {
			return
		}
		clients[k] = c
	}

	// Each connection: a terminal (first screen) then small keystroke writes.
	var wg sync.WaitGroup
	for k, c := range clients {
		wg.Add(1)
		go func(k int, c *ssh.Client) {
			defer wg.Done()
			s, err := c.NewSession()
			if err != nil {
				t.Errorf("connection %d: session: %v", k+1, err)
				return
			}
			defer s.Close()
			out, _ := s.StdoutPipe()
			in, _ := s.StdinPipe()
			if err := s.Start("claude"); err != nil {
				t.Errorf("connection %d: start: %v", k+1, err)
				return
			}
			if !within(t, 3*time.Second, fmt.Sprintf("connection %d: first screen", k+1), func() error {
				_, err := io.ReadFull(out, make([]byte, screenBytes))
				return err
			}) {
				return
			}
			br := bufio.NewReader(out)
			for i := 0; i < keys; i++ {
				want := fmt.Sprintf("ack %d-%d\n", k, i)
				if !within(t, 2*time.Second, fmt.Sprintf("connection %d: keystroke %d", k+1, i), func() error {
					if _, err := fmt.Fprintf(in, "%d-%d\n", k, i); err != nil {
						return err
					}
					got, err := br.ReadString('\n')
					if err == nil && got != want {
						err = fmt.Errorf("got %q", got)
					}
					return err
				}) {
					return
				}
			}
		}(k, c)
	}
	wg.Wait()
}
