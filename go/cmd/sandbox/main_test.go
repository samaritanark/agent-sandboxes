package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain lets a test run this binary as sandbox itself.
func TestMain(m *testing.M) {
	if os.Getenv("SANDBOX_TEST_MAIN") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestHostEnvironment: the commands get the host's environment. The token here is refused before
// anything is sent; without the environment, onboard would ask for one first.
func TestHostEnvironment(t *testing.T) {
	home := t.TempDir()
	c := exec.Command(os.Args[0], "onboard", "--agent", "claude")
	c.Env = append(os.Environ(), "SANDBOX_TEST_MAIN=1", "HOME="+home, "USERPROFILE="+home, "CLAUDE_CODE_OAUTH_TOKEN=not-a-token")
	out, err := c.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "that is not a token") {
		t.Fatalf("%v: %s", err, out)
	}
	if strings.Contains(string(out), "Paste the token") {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN was not read: %s", out)
	}
}
