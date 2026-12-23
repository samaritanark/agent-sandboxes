package app

import (
	"os"
	"testing"
)

// TestMain: the tests' git reads no configuration of the machine they run on (a launch reads the
// operator's git identity). A test that needs one sets it.
func TestMain(m *testing.M) {
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Exit(m.Run())
}
