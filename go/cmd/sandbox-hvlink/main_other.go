//go:build !linux

// Command sandbox-hvlink runs in the sandbox VM (Linux) only.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "sandbox-hvlink runs in the sandbox VM under Hyper-V (Linux) only")
	os.Exit(1)
}
