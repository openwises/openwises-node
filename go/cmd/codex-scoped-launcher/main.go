package main

import (
	"fmt"
	"openwises/platform/internal/codexprocess"
	"os"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		// Feature line for clients (Desktop): what this launcher accepts.
		fmt.Println("OpenWises launcher accepts: --model --model-any")
	}
	if codexprocess.ExecScopedCurrent(os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "OpenWises Codex: scoped launch failed")
		os.Exit(78)
	}
}
