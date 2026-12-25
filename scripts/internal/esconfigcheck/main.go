// Command esconfigcheck reports whether ES would accept a config file. It
// calls the product's own config.Load and the config's CheckTrustedPaths,
// which ES calls when it starts, so it cannot drift from what ES checks
// when it starts. A test in scripts/ pins that.
//
// It checks what config.Load checks (the JSON shape, unknown fields refused,
// and the static rules) and the parent-folder rule of the paths the config
// names, as ES checks them at its start (internal/pathtrust). It only looks:
// it makes no folder or file, takes no lock, opens no database and contacts
// nothing.
//
// Usage: esconfigcheck <absolute path to es.json>
// Exit status: 0 accepted, 1 refused (the reason is on stderr), 2 usage.
package main

import (
	"fmt"
	"os"

	"execution-substrate/es/config"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: esconfigcheck <absolute path to es.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "es config refused: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "es config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("es config accepted")
}
