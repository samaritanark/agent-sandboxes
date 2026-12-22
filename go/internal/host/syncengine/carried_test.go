package syncengine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// TestCarriedByCommits: a branch update whose commits have files the work-tree sync holds puts them
// up for review, once, although the branch moves; an unreadable host index is left as it is.
func TestCarriedByCommits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	git(t, host, "init", "-q", "--template=", "-b", "work")
	write(t, host, "a.txt", "a\n")
	write(t, host, ".envrc", "host\n")
	git(t, host, "add", ".")
	git(t, host, "commit", "-q", "-m", "one")
	store := &syncgate.Store{Dir: filepath.Join(state, "quarantine")}
	e := &Engine{Repo: host, StateFile: filepath.Join(state, "s.json"), Store: store, VM: pipeVM(t, vmdir)}
	if _, err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	commit := func(branch string, files ...string) {
		git(t, vmdir, "checkout", "-q", "-b", branch)
		for _, f := range files {
			write(t, vmdir, f, "agent\n")
			git(t, vmdir, "add", "-f", f)
		}
		git(t, vmdir, "commit", "-q", "-m", branch)
		git(t, vmdir, "checkout", "-q", "work") // the files leave the VM's work tree
	}
	commit("new", ".vscode/tasks.json", "docs/HEAD", "b.txt")
	for range 2 {
		if _, err := e.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	if git(t, host, "show", "new:b.txt") != "agent" {
		t.Error("the branch did not come over")
	}
	held, _ := store.List()
	var got []string
	for _, h := range held {
		got = append(got, h.Path)
		if !strings.Contains(h.Reason, "commits of branch new") {
			t.Errorf("%+v", h)
		}
	}
	if sorted(got) != ".vscode/tasks.json,docs/HEAD" {
		t.Errorf("held %v", got)
	}

	// staging: an index this parser cannot read stays the operator's
	idx := filepath.Join(host, ".git/index")
	os.WriteFile(idx, []byte("DIRC\x00\x00\x00\x09nonsense"), 0o644)
	write(t, vmdir, "c.txt", "c\n")
	git(t, vmdir, "add", "c.txt")
	rep, err := e.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(idx); !strings.HasSuffix(string(b), "nonsense") || !strings.Contains(strings.Join(rep.Notes, " "), "index cannot be read") {
		t.Errorf("the index was overwritten: %q %v", b, rep.Notes)
	}
}

// TestHostExecHeld: the engine asks what the host's git runs, and holds the VM's changes to it.
func TestHostExecHeld(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	git(t, host, "init", "-q", "--template=", "-b", "work")
	write(t, host, "tools/clean.sh", "host\n")
	git(t, host, "config", "filter.f.clean", "sh tools/clean.sh")
	e := &Engine{Repo: host, StateFile: filepath.Join(state, "s.json"), Store: &syncgate.Store{Dir: filepath.Join(state, "q")}, VM: pipeVM(t, vmdir)}
	if _, err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	write(t, vmdir, "tools/clean.sh", "agent\n")
	rep, err := e.Sync()
	if err != nil || sorted(rep.Quarantined) != "tools/clean.sh" || read(host, "tools/clean.sh") != "host\n" {
		t.Errorf("%v %+v", err, rep)
	}
}
