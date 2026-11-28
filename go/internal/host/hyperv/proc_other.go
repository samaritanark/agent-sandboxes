//go:build !windows

package hyperv

import (
	"errors"
	"fmt"
	"os"
)

var errNotWindows = errors.New("the hyperv driver runs on Windows only")

func startNetd(string) error { return errNotWindows }

// privateDir is Windows' permission fix; elsewhere the files' modes do it.
func privateDir(string) error { return nil }

// NetdMain is `sandbox __netd-hyperv DIR`, on Windows only.
func NetdMain([]string) int {
	fmt.Fprintln(os.Stderr, errNotWindows)
	return 1
}
