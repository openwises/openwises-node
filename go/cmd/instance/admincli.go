package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"openwises/platform/internal/instanceweb"
)

// runAdminCLI runs the server-terminal administrator one-shots
// (-admins, -admin-reset NAME, -turnstile-disable); exactly one is allowed.
func runAdminCLI(ctx context.Context, app *instanceweb.App, list bool, reset string, turnstileOff bool, in io.Reader, out, errw io.Writer) error {
	n := 0
	for _, on := range []bool{list, reset != "", turnstileOff} {
		if on {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("use one of -admins, -admin-reset NAME, -turnstile-disable at a time")
	}
	switch {
	case list:
		lines, err := instanceweb.AdminCLIList(ctx, app)
		if err != nil {
			return err
		}
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
		return nil
	case turnstileOff:
		if err := instanceweb.AdminCLITurnstileDisable(ctx, app); err != nil {
			return err
		}
		fmt.Fprintln(out, "Turnstile disabled locally; passwords and user Passkey settings unchanged.")
		return nil
	}
	pw, err := readNewPassword(in, errw, reset)
	if err != nil {
		return err
	}
	gen, err := instanceweb.AdminCLIReset(ctx, app, reset, pw)
	if err != nil {
		return err
	}
	if gen != "" {
		fmt.Fprintf(out, "ok: temporary password for %s (shown once): %s\n", reset, gen)
	} else {
		fmt.Fprintf(out, "ok: password for %s reset\n", reset)
	}
	fmt.Fprintln(out, "Sign in at /admin/login and set a permanent password (required at this sign-in). No restart needed.")
	return nil
}

// readNewPassword returns "" (generate one) or the password from in. On a
// terminal it prompts twice with echo off (stty); if echo cannot be turned
// off it does not ask and a temporary password is generated instead.
// Otherwise it reads the first line of in.
func readNewPassword(in io.Reader, errw io.Writer, name string) (string, error) {
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		if !setEcho(f, false) {
			fmt.Fprintln(errw, "terminal echo cannot be turned off; generating a temporary password instead")
			return "", nil
		}
		defer func() { setEcho(f, true); fmt.Fprintln(errw) }()
		r := bufio.NewReader(f)
		fmt.Fprintf(errw, "New password for %s (Enter = generate a temporary one): ", name)
		a, err := readLine(r)
		if err != nil || a == "" {
			return "", err
		}
		fmt.Fprint(errw, "\nRepeat: ")
		b, err := readLine(r)
		if err != nil {
			return "", err
		}
		if a != b {
			return "", fmt.Errorf("passwords do not match; nothing changed")
		}
		return a, nil
	}
	return readLine(bufio.NewReader(in))
}

func readLine(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func setEcho(f *os.File, on bool) bool {
	arg := "-echo"
	if on {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = f
	return cmd.Run() == nil
}
