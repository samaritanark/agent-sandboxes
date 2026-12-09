package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

func bindingsHome(t *testing.T) Env {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".sandbox", "profiles"), 0o755)
	os.WriteFile(filepath.Join(home, ".sandbox", "profiles", "p.yaml"),
		[]byte("tier: 1\nsecrets:\n  - GH_TOKEN\n  - NPM_TOKEN\n  - GH_TOKEN\n"), 0o644)
	e := fixtureEnv("full", home, "", nil)
	e.RunHandoff = nil
	return e
}

// TestRunBindings: the pre-pass names a profile's secrets once each, though none is in the store
// yet, and prints nothing.
func TestRunBindings(t *testing.T) {
	e := bindingsHome(t)
	var out bytes.Buffer
	e.Stdin = &out
	names, _, ok, rc := RunBindings([]string{"--profile", "p"}, e)
	if !ok || rc != 0 || strings.Join(names, " ") != "GH_TOKEN NPM_TOKEN" {
		t.Fatalf("%q %v %d", names, ok, rc)
	}
	// a dependency's secrets follow the profile's, a name in both once
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "config", "catalogue"), 0o755)
	os.WriteFile(filepath.Join(root, "config", "catalogue", "pg.yaml"), []byte("kind: service\nimage: docker.io/library/postgres@sha256:"+
		strings.Repeat("a", 64)+"\nport: 5432\nsecrets:\n  - PG_PASSWORD\n  - GH_TOKEN\n"), 0o644)
	os.WriteFile(filepath.Join(e.Home, ".sandbox", "profiles", "d.yaml"), []byte("tier: 1\nsecrets:\n  - GH_TOKEN\nservices:\n  - pg\n"), 0o644)
	e.SandboxRoot = root
	if names, _, ok, _ := RunBindings([]string{"--profile", "d"}, e); !ok || strings.Join(names, " ") != "GH_TOKEN PG_PASSWORD" {
		t.Errorf("dependency: %q %v", names, ok)
	}
	os.WriteFile(filepath.Join(e.Home, ".sandbox", "profiles", "x.yaml"), []byte("tier: 1\nsecrets:\n  - GH_TOKEN\nservices:\n  - nope\n"), 0o644)
	if names, _, ok, rc := RunBindings([]string{"--profile", "x"}, e); ok || rc != 1 || names != nil {
		t.Errorf("an unknown dependency: %q %v %d", names, ok, rc)
	}
	if names, _, ok, _ := RunBindings(nil, e); !ok || len(names) != 0 {
		t.Errorf("no profile: %q %v", names, ok)
	}
	if _, _, ok, rc := RunBindings([]string{"--bogus"}, e); ok || rc != 1 {
		t.Errorf("a refused launch: %v %d", ok, rc)
	}
	if _, _, ok, rc := RunBindings([]string{"--help"}, e); ok || rc != 0 {
		t.Errorf("help: %v %d", ok, rc)
	}
	// what run would print when it stops, for the host to show
	var errb bytes.Buffer
	if _, ok, rc := RunPrepassTo([]string{"--bogus"}, e, &errb); ok || rc != 1 || !strings.Contains(errb.String(), "ERROR: Unknown option: --bogus") {
		t.Errorf("a refused launch's message: %v %d %q", ok, rc, errb.String())
	}
	// two repositories with one basename: run stops on the duplicate (the pre-pass does not check
	// that the repositories exist, which the host has not synced yet)
	errb.Reset()
	if _, ok, rc := RunPrepassTo([]string{"--repo", "/a/infra", "--repo", "/b/infra"}, e, &errb); ok || rc != 1 ||
		!strings.Contains(errb.String(), "duplicate --repo basename 'infra'") {
		t.Errorf("duplicate basename: %v %d %q", ok, rc, errb.String())
	}
	// the repositories, as run sees them, before they exist in the VM
	if _, repos, ok, rc := RunBindings([]string{"--repo", "/not/synced/yet"}, e); !ok || strings.Join(repos, " ") != "/not/synced/yet" {
		t.Errorf("unsynced repo: %q %v %d", repos, ok, rc)
	}
	other := t.TempDir()
	for _, r := range []string{filepath.Join(e.Home, "code/app"), filepath.Join(e.Home, "b"), other} {
		os.MkdirAll(r, 0o755)
		if out, err := exec.Command("git", "init", "-q", r).CombinedOutput(); err != nil {
			t.Fatalf("%s %v", out, err)
		}
	}
	os.WriteFile(filepath.Join(e.Home, ".sandbox", "profiles", "r.yaml"), []byte("tier: 1\ndefault_repo: ~/code/app\n"), 0o644)
	if _, repos, ok, rc := RunBindings([]string{"--profile", "r"}, e); !ok || strings.Join(repos, " ") != e.Home+"/code/app" {
		t.Errorf("default repo: %q %v %d", repos, ok, rc)
	}
	if _, repos, ok, rc := RunBindings([]string{"--repo", other, "--repo=~/b"}, e); !ok || strings.Join(repos, " ") != other+" "+e.Home+"/b" {
		t.Errorf("repos: %q %v %d", repos, ok, rc)
	}
	if _, err := os.Stat(e.LogsDir); err == nil {
		t.Error("the pre-pass wrote the logs directory")
	}
}

// TestPrepassHistoryRepo: --history-repo (or a profile's history_repo:) names one of the launch's
// repositories, as written there, at tier 2 or 3; anything else stops the launch with why.
func TestPrepassHistoryRepo(t *testing.T) {
	e := bindingsHome(t)
	// v2 had no such option
	if _, ok, rc := RunPrepass([]string{"--history-repo", "/x"}, e); ok || rc != 1 {
		t.Errorf("legacy mode took --history-repo: %v %d", ok, rc)
	}
	defer deviation.Force(deviation.HistoryRepo)()
	a, b := e.Home+"/code/a", e.Home+"/code/b"
	cases := []struct {
		args []string
		want string // the history repository, or the stop's message
		ok   bool
	}{
		{[]string{"--tier", "2", "--repo", a, "--repo", b, "--history-repo", b}, b, true},
		{[]string{"--tier", "2", "--repo", a, "--repo", b, "--history-repo=~/code/b/"}, b, true},
		{[]string{"--tier", "2", "--repo", a, "--repo", b}, "", true},
		{[]string{"--tier", "2", "--repo", a, "--history-repo", b}, "--history-repo " + b + " is not one of this launch's repositories", false},
		{[]string{"--repo", a, "--history-repo", a}, "--history-repo needs tier 2 or 3", false},
	}
	for _, tc := range cases {
		var errb bytes.Buffer
		p, ok, _ := RunPrepassTo(tc.args, e, &errb)
		switch {
		case ok != tc.ok:
			t.Errorf("%q: ok %v, %q", tc.args, ok, errb.String())
		case ok && p.HistoryRepo != tc.want:
			t.Errorf("%q: history repo %q", tc.args, p.HistoryRepo)
		case !ok && !strings.Contains(errb.String(), tc.want):
			t.Errorf("%q: %q", tc.args, errb.String())
		}
	}
	// from a profile; the command line wins
	os.WriteFile(filepath.Join(e.Home, ".sandbox", "profiles", "h.yaml"), []byte("tier: 2\nhistory_repo: ~/code/a\n"), 0o644)
	if p, ok, _ := RunPrepass([]string{"--profile", "h", "--repo", a, "--repo", b}, e); !ok || p.HistoryRepo != a {
		t.Errorf("profile: %+v %v", p, ok)
	}
	if p, ok, _ := RunPrepass([]string{"--profile", "h", "--repo", a, "--repo", b, "--history-repo", b}, e); !ok || p.HistoryRepo != b {
		t.Errorf("command line over profile: %+v %v", p, ok)
	}
}

// TestRunSecretPresent: run asks the hook, not the VM's secrets directory, whether the host pushed
// a secret, and stops with v2's message when it did not.
func TestRunSecretPresent(t *testing.T) {
	e := bindingsHome(t)
	var asked []string
	e.SecretPresent = func(n string) bool { asked = append(asked, n); return n != "NPM_TOKEN" }
	var stdout, stderr bytes.Buffer
	rc := Run([]string{"run", "--profile", "p"}, e, &stdout, &stderr)
	if rc != 1 || !strings.Contains(stderr.String(), "Profile 'p' requires secret 'NPM_TOKEN' but it's not in the host-side store.") {
		t.Fatalf("%d %s", rc, stderr.String())
	}
	if strings.Join(asked, " ") != "GH_TOKEN NPM_TOKEN" {
		t.Errorf("asked %q", asked)
	}
}

// TestRunPrepassInfra: a tier 3 launch names its infra tokens (variable and host path, though the
// file is not in the VM) and its --infra-endpoint hosts; below tier 3 there are none.
func TestRunPrepassInfra(t *testing.T) {
	e := bindingsHome(t)
	p, ok, rc := RunPrepass([]string{"--tier", "3", "--repo", "/not/synced/yet", "--infra-token", "vault=/host/tok", "--infra-token", "/host/plain",
		"--infra-endpoint", "https://Vault.corp.example:8200/v1", "--infra-endpoint", "https://vault.corp.example/x"}, e)
	if !ok || rc != 0 {
		t.Fatalf("%v %d", ok, rc)
	}
	if len(p.InfraTokens) != 2 || p.InfraTokens[0] != (InfraToken{Env: "INFRA_TOKEN_vault", Path: "/host/tok"}) ||
		p.InfraTokens[1] != (InfraToken{Env: "INFRA_TOKEN", Path: "/host/plain"}) || strings.Join(p.InfraHosts, ",") != "vault.corp.example" {
		t.Errorf("%+v", p)
	}
	if p, ok, _ := RunPrepass([]string{"--infra-token", "/host/tok"}, e); !ok || len(p.InfraTokens) != 0 {
		t.Errorf("tier 1: %+v %v", p, ok)
	}
}
