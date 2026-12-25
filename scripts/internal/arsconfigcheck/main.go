// Command arsconfigcheck reports whether ARS would accept a config file. It
// calls the product's own config.Load and the config's CheckTrustedPaths,
// which ARS calls when it starts, so it cannot drift from what ARS checks
// when it starts. A test in scripts/ pins that.
//
// It checks what config.Load checks (the JSON shape, unknown fields refused,
// and the static rules) and the parent-folder rule of the paths the config
// names, as ARS checks them at its start (internal/pathtrust). It only looks:
// it makes no folder or file, takes no lock, opens no database and contacts
// nothing.
//
// Usage: arsconfigcheck <absolute path to ars.json>
// Exit status: 0 accepted, 1 refused (the reason is on stderr), 2 usage.
//
// When ARS_CONFIG_CHECK_RUNTIME_DIR_MADE is "1", the check is of the config a
// service upgrade would write, whose drop-in makes storage.runtime_dir with
// systemd: a missing storage.runtime_dir is then accepted when the folder
// above it passes the rule. ARS's own start always requires the folder.
package main

import (
	"fmt"
	"os"

	"execution-substrate/ars/config"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: arsconfigcheck <absolute path to ars.json>")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	if os.Getenv("ARS_CONFIG_CHECK_RUNTIME_DIR_MADE") == "1" {
		if err := cfg.CheckTrustedPathsWithRuntimeDirMadeAtStart(); err != nil {
			fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
			os.Exit(1)
		}
	} else if err := cfg.CheckTrustedPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ars config accepted")
}
