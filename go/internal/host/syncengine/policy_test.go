package syncengine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// TestRestorePolicy: a launch's pass puts the host's policy files back in the VM, whatever a session
// did to them there, once the VM's version is held; a live pass only holds it.
func TestRestorePolicy(t *testing.T) {
	const cfg = "leakscan_dep_exclusions: off\n"
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, host, ".sandbox/config.yaml", cfg)
	write(t, host, ".gitleaksignore", "a:r:1\n")
	write(t, host, "a.txt", "a\n")
	store := &syncgate.Store{Dir: filepath.Join(state, "quarantine")}
	vm := pipeVM(t, vmdir)
	e := &Engine{Repo: host, StateFile: filepath.Join(state, "sync.json"), Store: store, VM: vm}
	pass := func(launch bool) Report {
		t.Helper()
		e.RestorePolicy = launch
		rep, err := e.Sync()
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	same := func(what string) {
		t.Helper()
		for _, p := range []string{".sandbox/config.yaml", ".gitleaksignore", ".betterleaksignore", ".sandbox/extra"} {
			if read(vmdir, p) != read(host, p) || exists(vmdir, p) != exists(host, p) {
				t.Errorf("%s: %s in the VM is %q", what, p, read(vmdir, p))
			}
		}
	}
	if rep := pass(true); len(rep.Restored) != 0 {
		t.Errorf("first pass restored %v", rep.Restored)
	}
	same("first")

	// the agent changes one, adds two, deletes one: held in the session, still there; then restored
	write(t, vmdir, ".sandbox/config.yaml", "leakscan_dep_exclusions: on\n")
	write(t, vmdir, ".betterleaksignore", "secret.txt:r:1\n")
	write(t, vmdir, ".sandbox/extra", "x\n")
	os.Remove(filepath.Join(vmdir, ".gitleaksignore"))
	write(t, vmdir, "a.txt", "agent\n")
	write(t, vmdir, ".vscode/settings.json", "{}\n") // held too, but not a policy file
	const all = ".betterleaksignore,.gitleaksignore,.sandbox/config.yaml,.sandbox/extra"
	if rep := pass(false); sorted(rep.Quarantined) != all+",.vscode/settings.json" || len(rep.Restored) != 0 || read(vmdir, ".betterleaksignore") == "" {
		t.Errorf("live: %+v", rep)
	}
	if rep := pass(true); sorted(rep.Restored) != all || len(rep.Quarantined) != 0 {
		t.Errorf("launch: %+v", rep)
	}
	same("after the launch's pass")
	if read(host, ".sandbox/config.yaml") != cfg || exists(host, ".betterleaksignore") || read(host, "a.txt") != "agent\n" {
		t.Error("the host's files")
	}
	if read(vmdir, ".vscode/settings.json") != "{}\n" {
		t.Error("a held file that is not a policy file was taken from the VM")
	}
	if held, _ := store.List(); len(held) != 5 {
		t.Errorf("held %d", len(held))
	}
	if rep := pass(true); rep.Moved() || len(rep.Restored) != 0 {
		t.Errorf("not settled: %+v", rep)
	}

	// the operator's own change goes to the VM as any does, and wins over a change on both sides
	write(t, host, ".sandbox/config.yaml", cfg+"masked_paths:\n  - b\n")
	if rep := pass(true); sorted(rep.ToVM) != ".sandbox/config.yaml" || len(rep.Restored) != 0 {
		t.Errorf("host change: %+v", rep)
	}
	write(t, host, ".gitleaksignore", "b:r:2\n")
	write(t, vmdir, ".gitleaksignore", "c:r:3\n")
	if rep := pass(true); sorted(rep.Conflicts) != ".gitleaksignore" || sorted(rep.Restored) != ".gitleaksignore" {
		t.Errorf("both: %+v", rep)
	}
	same("both changed")

	// .sandbox replaced by a link to the agent's own settings
	write(t, vmdir, "mine/config.yaml", "x: y\n")
	os.RemoveAll(filepath.Join(vmdir, ".sandbox"))
	os.Symlink("mine", filepath.Join(vmdir, ".sandbox"))
	pass(true)
	same("a link")
	if st, err := os.Lstat(filepath.Join(vmdir, ".sandbox")); err != nil || !st.IsDir() {
		t.Error("the link stayed")
	}

	// what cannot be put back fails a launch's pass, not a live one
	os.Remove(filepath.Join(vmdir, ".gitleaksignore"))
	os.MkdirAll(filepath.Join(vmdir, ".gitleaksignore"), 0o755)
	e.RestorePolicy = true
	fails := func(what string) {
		t.Helper()
		if _, err := e.Sync(); err == nil || !strings.Contains(err.Error(), ".gitleaksignore") {
			t.Errorf("%s: %v", what, err)
		}
	}
	fails("a directory in the way")
	n, _ := store.List()
	fails("still in the way")
	if m, _ := store.List(); len(m) != len(n) {
		t.Errorf("a failed pass held the change again: %d, then %d", len(n), len(m))
	}
	pass(false)
	os.Remove(filepath.Join(vmdir, ".gitleaksignore"))
	write(t, vmdir, ".gitleaksignore", "agent\n")
	e.VM = &busyVM{VM: vm, path: ".gitleaksignore"}
	e.RestorePolicy = true
	fails("refused by the VM")
	e.VM = vm
	pass(true)
	same("at last")
}

// TestRestorePolicyMasked: a policy file the host's config masks never crosses, restored or not.
func TestRestorePolicyMasked(t *testing.T) {
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, host, ".sandbox/config.yaml", "masked_paths:\n  - .betterleaksignore\n")
	write(t, host, ".betterleaksignore", "HOST-ONLY\n")
	e := &Engine{Repo: host, StateFile: filepath.Join(state, "sync.json"), VM: pipeVM(t, vmdir), RestorePolicy: true,
		Store: &syncgate.Store{Dir: filepath.Join(state, "quarantine")}}
	for _, agent := range []string{"", "a:r:1\n"} {
		if agent != "" {
			write(t, vmdir, ".betterleaksignore", agent)
		}
		if _, err := e.Sync(); err != nil {
			t.Fatal(err)
		}
		if exists(vmdir, ".betterleaksignore") {
			t.Errorf("the VM has %q", read(vmdir, ".betterleaksignore"))
		}
	}
}
