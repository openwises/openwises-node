//go:build linux

package termholder

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

var ErrTooMany = errors.New("termholder: too many open terminals for this seat")

// Attach connects stdio (the SSH channel) to the tab's holder, starting the
// holder with argv first when none is running. `spawn` is the command line
// that runs `Serve` (normally this binary with "serve"). The framed protocol
// passes through unchanged: the client speaks to the holder directly.
func Attach(home, tab string, spawn []string, stdin io.Reader, stdout io.Writer) error {
	if !ValidTab(tab) {
		return errors.New("termholder: bad tab id")
	}
	sock := filepath.Join(Dir(home, tab), "sock")
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		if len(Live(home)) >= MaxHolders {
			return ErrTooMany
		}
		if err := startDetached(spawn); err != nil {
			return err
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, err = net.DialTimeout("unix", sock, time.Second)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			return err
		}
	}
	defer c.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c, stdin); done <- struct{}{} }()
	go func() { _, _ = io.Copy(stdout, c); done <- struct{}{} }()
	<-done
	return nil
}

func startDetached(argv []string) error {
	if len(argv) == 0 {
		return errors.New("termholder: no holder command")
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
