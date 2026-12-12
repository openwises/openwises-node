package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestReadNewPasswordFromStdin(t *testing.T) {
	var errw bytes.Buffer
	for in, want := range map[string]string{"": "", "\n": "", "Secret123456\n": "Secret123456", "Secret123456\r\nrest\n": "Secret123456", "NoNewline12345": "NoNewline12345"} {
		got, err := readNewPassword(strings.NewReader(in), &errw, "admin")
		if err != nil || got != want {
			t.Errorf("stdin %q: got %q %v, want %q", in, got, err, want)
		}
	}
	if errw.Len() != 0 {
		t.Fatalf("piped stdin must not prompt: %q", errw.String())
	}
}

func TestAdminCLIOneModeAtATime(t *testing.T) {
	var out, errw bytes.Buffer
	for _, c := range []struct {
		list  bool
		reset string
		ts    bool
	}{{false, "", false}, {true, "admin", false}, {true, "", true}, {false, "admin", true}} {
		if err := runAdminCLI(context.Background(), nil, c.list, c.reset, c.ts, strings.NewReader(""), &out, &errw); err == nil || !strings.Contains(err.Error(), "one of") {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}
