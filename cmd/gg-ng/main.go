// Package main implements the gg-ng entrypoint.
package main

import (
	"fmt"
	"os"

	"github.com/gg-ng/gg-ng/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
