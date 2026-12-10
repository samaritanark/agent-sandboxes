package syncengine

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// vmHolds reports whether any file in the VM copy, .git included, contains s.
func vmHolds(t *testing.T, vmdir, s string) string {
	t.Helper()
	found := ""
	filepath.WalkDir(vmdir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), s) {
				found = p
			}
		}
		return nil
	})
	return found
}

// TestCommittedMaskedPlaced: a masked file git tracks reaches the VM as git has it (so the VM's
// git sees it unchanged), never as the host's own copy; the agent's version is kept for review and
// not overwritten; a new commit replaces the placed version, and untracking it removes it.
func TestCommittedMaskedPlaced(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	git(t, host, "init", "-q", "--template=", "-b", "main")
	write(t, host, "a.txt", "a\n")
	write(t, host, ".env", "canary-1\n")
	write(t, host, ".kube/config", "committed-kube\n")
	git(t, host, "add", ".")
	git(t, host, "commit", "-q", "-m", "canary")
	write(t, host, ".env.local", "untracked-secret\n") // masked, untracked: never crosses
	store := &syncgate.Store{Dir: filepath.Join(state, "quarantine")}
	e := &Engine{Repo: host, StateFile: filepath.Join(state, "sync.json"), Store: store, VM: pipeVM(t, vmdir)}
	sync := func() Report {
		t.Helper()
		rep, err := e.Sync()
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	sync()
	if read(vmdir, ".env") != "canary-1\n" || read(vmdir, ".kube/config") != "committed-kube\n" || exists(vmdir, ".env.local") {
		t.Fatalf("first sync: .env %q, .kube/config %q, .env.local there: %v", read(vmdir, ".env"), read(vmdir, ".kube/config"), exists(vmdir, ".env.local"))
	}
	if st := git(t, vmdir, "status", "--porcelain"); st != "" {
		t.Errorf("the VM's git sees changes: %q", st)
	}

	// the operator's own change to the file stays on the host; the VM keeps git's version
	write(t, host, ".env", "LOCAL-SECRET\n")
	if rep := sync(); len(rep.Quarantined) != 0 {
		t.Errorf("quarantined %v", rep.Quarantined)
	}
	if read(vmdir, ".env") != "canary-1\n" {
		t.Errorf("VM .env %q", read(vmdir, ".env"))
	}
	for _, s := range []string{"LOCAL-SECRET", "untracked-secret"} {
		if p := vmHolds(t, vmdir, s); p != "" {
			t.Fatalf("%s reached the VM in %s", s, p)
		}
	}

	// the agent's edit is held for review once, never written to the host, and not overwritten
	write(t, vmdir, ".env", "agent\n")
	if rep := sync(); sorted(rep.Quarantined) != ".env" {
		t.Errorf("agent edit: quarantined %v", rep.Quarantined)
	}
	if rep := sync(); len(rep.Quarantined) != 0 || read(vmdir, ".env") != "agent\n" || read(host, ".env") != "LOCAL-SECRET\n" {
		t.Errorf("after: quarantined %v, VM %q, host %q", rep.Quarantined, read(vmdir, ".env"), read(host, ".env"))
	}
	// restored by the agent: the committed version again, nothing held
	git(t, vmdir, "checkout", "--", ".env")
	if rep := sync(); len(rep.Quarantined) != 0 {
		t.Errorf("restore: quarantined %v", rep.Quarantined)
	}

	// a new commit on the host replaces the placed version
	write(t, host, ".env", "canary-2\n")
	git(t, host, "commit", "-q", "-am", "rotate")
	sync()
	if read(vmdir, ".env") != "canary-2\n" {
		t.Errorf("after the host's commit: VM .env %q", read(vmdir, ".env"))
	}
	if st := git(t, vmdir, "status", "--porcelain"); st != "" {
		t.Errorf("the VM's git sees changes after the commit: %q", st)
	}

	// deleted on the host (still tracked): the placed version goes, as the host's git sees it
	os.Remove(filepath.Join(host, ".kube", "config"))
	sync()
	if exists(vmdir, ".kube/config") {
		t.Errorf("a masked file the host deleted is still in the VM")
	}

	// untracked on the host (the file kept): the placed version goes
	git(t, host, "rm", "-q", "--cached", ".env")
	sync()
	if exists(vmdir, ".env") {
		t.Errorf("an untracked masked file is still in the VM: %q", read(vmdir, ".env"))
	}
}
