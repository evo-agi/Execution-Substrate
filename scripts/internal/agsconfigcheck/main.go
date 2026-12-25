// Command agsconfigcheck reports whether AGS would accept a config file. It
// calls the product's own config.Load and the config's CheckTrustedPaths,
// which AGS calls when it starts, so it cannot drift from what AGS checks
// when it starts. A test in scripts/ pins that.
//
// It checks what config.Load checks (the file's mode, the JSON shape, unknown
// fields refused, and the static rules, among them the signing key rules of
// .docs/system_overview/contracts.md section 3B) and the parent-folder rule of
// the paths the config names, as AGS checks them at its start
// (internal/pathtrust). It only looks: it makes no folder or file, takes no
// lock, opens no database and contacts nothing.
//
// Usage: agsconfigcheck <absolute path to ags.json>
// Exit status: 0 accepted, 1 refused (the reason is on stderr), 2 usage.
package main

import (
	"fmt"
	"os"

	"execution-substrate/ags/config"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: agsconfigcheck <absolute path to ags.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ags config refused: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "ags config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ags config accepted")
}
