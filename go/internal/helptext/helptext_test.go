package helptext

import (
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string // a line the help starts with; "" for no help
	}{
		{nil, "sandbox 3.1.0 — "},
		{[]string{"--help"}, "sandbox 3.1.0 — "},
		{[]string{"-h"}, "sandbox 3.1.0 — "},
		{[]string{"help"}, "sandbox 3.1.0 — "},
		{[]string{"run", "--help"}, "sandbox run — "},
		{[]string{"run", "--tier", "2", "-h"}, "sandbox run — "},
		{[]string{"stop", "ses-1", "--help"}, "Usage: sandbox stop <SESSION_ID>"},
		{[]string{"link", "https://example.org/o.git", "--help"}, "sandbox link"},
		{[]string{"secret", "--help"}, "sandbox secret — "},
		{[]string{"stop", "ses-1"}, ""},
		{[]string{"run", "--", "--help"}, ""},
		{[]string{"onboard", "--help"}, ""}, // the host's own usage
		{[]string{"nosuch", "--help"}, ""},
	} {
		got, ok := Command(c.args, "3.1.0")
		if c.want == "" {
			if ok {
				t.Errorf("%q: help %q", c.args, got)
			}
			continue
		}
		if !ok || !strings.HasPrefix(got, c.want) {
			t.Errorf("%q: %v %q", c.args, ok, got)
		}
	}
}

// TestTopLevel: v3's commands are listed, v2's removed and Kubernetes-era ones are not, and no help
// text describes pods, k3s, Cilium, or Hubble.
func TestTopLevel(t *testing.T) {
	top, _ := Get("usage", "x")
	for _, c := range []string{"run", "resume", "allow", "list", "logs", "flows", "stop", "cleanup", "check", "sync",
		"mask", "exceptions", "vet", "profile", "link", "onboard", "secret", "install", "uninstall", "upgrade",
		"migrate", "vm", "status", "doctor", "rebuild", "setup-proxy-cert", "version"} {
		if !strings.Contains(top, "\n  "+c+" ") {
			t.Errorf("top-level help lacks %s", c)
		}
	}
	if strings.Contains(top, "configure-network") {
		t.Error("top-level help lists configure-network, removed in v3")
	}
	ents, _ := texts.ReadDir(".")
	for _, e := range ents {
		b, _ := texts.ReadFile(e.Name())
		for _, w := range []string{" pod ", " pods", "k3s", "Cilium", "Hubble", "K8s Secret", "manifest"} {
			if strings.Contains(string(b), w) {
				t.Errorf("%s mentions %q", e.Name(), w)
			}
		}
	}
}
