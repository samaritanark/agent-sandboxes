// Command trustedroot refreshes the Sigstore trusted root the host binary pins
// (internal/host/imagesig/trusted_root.json): it fetches trusted_root.json from Sigstore's
// public-good TUF repository with sigstore-go's TUF client, which checks it against the TUF root
// sigstore-go embeds, and writes it only if it parses as a trusted root.
//
//	cd go && go run ./tools/trustedroot
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

func main() {
	opts := tuf.DefaultOptions()
	cache, err := os.MkdirTemp("", "sigstore-tuf-")
	if err != nil {
		fail(err)
	}
	defer os.RemoveAll(cache)
	opts.CachePath = cache
	c, err := tuf.New(opts)
	if err != nil {
		fail(err)
	}
	b, err := c.GetTarget("trusted_root.json")
	if err != nil {
		fail(err)
	}
	if _, err := root.NewTrustedRootFromJSON(b); err != nil {
		fail(fmt.Errorf("the fetched trusted root does not parse: %w", err))
	}
	out := filepath.Join("internal", "host", "imagesig", "trusted_root.json")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("wrote %s (%d bytes)\n", out, len(b))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "trustedroot:", err)
	os.Exit(1)
}
