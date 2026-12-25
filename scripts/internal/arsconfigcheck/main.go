// Command arsconfigcheck reports whether ARS would accept a config file. It
// calls the product's own config.Load and nothing else, so it cannot drift
// from what ARS checks when it starts. A test in scripts/ pins that.
//
// It checks only what config.Load checks: the JSON shape (unknown fields
// refused) and the static rules. Files and folders the config names (TLS keys
// and certificates, the storage folders) are opened by ARS when it starts, not
// here.
//
// Usage: arsconfigcheck <absolute path to ars.json>
// Exit status: 0 accepted, 1 refused (the reason is on stderr), 2 usage.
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
	if _, err := config.Load(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ars config accepted")
}
