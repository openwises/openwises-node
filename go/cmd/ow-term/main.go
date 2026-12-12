// ow-term: terminal holder for OpenWises workspaces (speed plan, batch 3).
// Runs as the seat user inside the workspace.
//
//	ow-term attach <tab> [--cols N --rows N] -- <command...>   (the SSH channel command)
//	ow-term serve  <tab> [--cols N --rows N] -- <command...>   (started by attach)
//	ow-term list                                              (tabs with a live holder, JSON)
//	ow-term --help                                            (feature line for clients)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"openwises/platform/internal/termholder"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ow-term attach|serve <tab> [--cols N --rows N] -- <command...> | ow-term list")
	os.Exit(64)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		os.Exit(70)
	}
	switch os.Args[1] {
	case "--help", "-h":
		// Feature line for clients (Desktop): protocol version and commands.
		fmt.Println("OpenWises term holder: protocol 1; attach serve list")
	case "list":
		_ = json.NewEncoder(os.Stdout).Encode(termholder.Live(home))
	case "attach", "serve":
		if len(os.Args) < 3 || !termholder.ValidTab(os.Args[2]) {
			usage()
		}
		tab := os.Args[2]
		var o termholder.Options
		rest := os.Args[3:]
		for len(rest) > 0 && rest[0] != "--" {
			if len(rest) < 2 {
				usage()
			}
			n, err := strconv.ParseUint(rest[1], 10, 16)
			if err != nil {
				usage()
			}
			switch rest[0] {
			case "--cols":
				o.Cols = uint16(n)
			case "--rows":
				o.Rows = uint16(n)
			default:
				usage()
			}
			rest = rest[2:]
		}
		if len(rest) < 2 {
			usage()
		}
		argv := rest[1:]
		if os.Args[1] == "serve" {
			if err := termholder.Serve(termholder.Dir(home, tab), argv, o); err != nil {
				os.Exit(1)
			}
			return
		}
		self, err := os.Executable()
		if err != nil {
			os.Exit(70)
		}
		spawn := append([]string{self, "serve"}, os.Args[2:]...)
		if err := termholder.Attach(home, tab, spawn, os.Stdin, os.Stdout); err != nil {
			if err == termholder.ErrTooMany {
				fmt.Fprintln(os.Stderr, "Too many open terminals for this seat. Close some first.")
				os.Exit(75)
			}
			fmt.Fprintln(os.Stderr, "OpenWises terminal: could not start")
			os.Exit(1)
		}
	default:
		usage()
	}
}
