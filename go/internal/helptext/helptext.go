// Package helptext is v3's help: the texts `sandbox --help` and `sandbox <command> --help` print
// where v3 differs from v2 (its commands, the options it added, and no pods or cluster), and v2's
// own where nothing differs. Both the host binary and the in-VM CLI print them, so help works
// before the VM exists and without it running. The in-VM CLI's v2 texts (internal/cli/usage) stay
// as the bash printed them, for the differential tests' legacy mode (deviation.V3Help).
package helptext

import (
	"embed"
	"strings"
)

//go:embed *.txt
var texts embed.FS

// Get is the help for name ("usage" for the top level, "usage_<command>" for a command) with
// @VERSION@ replaced; ok is false when v3 has no text of its own for it.
func Get(name, version string) (text string, ok bool) {
	b, err := texts.ReadFile(name + ".txt")
	if err != nil {
		return "", false
	}
	return strings.ReplaceAll(string(b), "@VERSION@", version), true
}

// Command is the help for a command line asking for it: the top level for no arguments, -h,
// --help, or help, and a command's own when -h or --help is among its arguments (before any "--"),
// so that `sandbox stop <ID> --help` shows help rather than stopping the session. ok is false when
// the line does not ask for help or v3 has no text for the command (its own code prints that).
func Command(args []string, version string) (text string, ok bool) {
	if len(args) == 0 {
		return Get("usage", version)
	}
	switch args[0] {
	case "-h", "--help", "help":
		return Get("usage", version)
	}
	for _, a := range args[1:] {
		if a == "--" {
			break
		}
		if a == "-h" || a == "--help" {
			return Get("usage_"+args[0], version)
		}
	}
	return "", false
}
