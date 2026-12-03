package syncengine

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
	"github.com/samaritanark/agent-sandboxes/go/internal/syncproto"
)

// busyVM refuses every write to one path, as the VM's sync agent did for a .git/config covered by a
// session view's read-only bind (renameat: device or resource busy).
type busyVM struct {
	VM
	path string
}

func (b *busyVM) Call(h syncproto.Header, body []byte) (syncproto.Header, []byte, error) {
	if h.Op == syncproto.OpWrite && h.Path == b.path {
		return syncproto.Header{Err: "write " + h.Path + ": renameat: device or resource busy"}, nil, nil
	}
	return b.VM.Call(h, body)
}

// TestStuckRepoRecovers is a repository the live sync once left stuck: a host change the VM
// refused failed every pass, so no pass saved its state; the VM's master, withheld as a protected
// branch, never took the host's later master; and a branch both sides moved alike was a conflict,
// quarantined again each pass.
func TestStuckRepoRecovers(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	host, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	git(t, host, "init", "-q", "--template=", "-b", "master")
	write(t, host, "a.txt", "a\n")
	git(t, host, "add", "a.txt")
	git(t, host, "commit", "-q", "-m", "one")
	store := &syncgate.Store{Dir: filepath.Join(state, "quarantine")}
	stateFile := filepath.Join(state, "sync.json")
	e := &Engine{Repo: host, StateFile: stateFile, Store: store, VM: pipeVM(t, vmdir)}
	if _, err := e.Sync(); err != nil {
		t.Fatal(err)
	}

	// the agent commits on master: withheld
	write(t, vmdir, "m.txt", "agent\n")
	git(t, vmdir, "add", "m.txt")
	git(t, vmdir, "commit", "-q", "-m", "agent on master")
	if _, err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	held, _ := store.List()
	if len(held) != 1 || held[0].Path != ".git/refs/heads/master" {
		t.Fatalf("withheld: %+v", held)
	}

	// the host moves master too, and its .git/config changes (an editor's branch setting)
	git(t, host, "commit", "-q", "--allow-empty", "-m", "host on master")
	hostMaster := git(t, host, "rev-parse", "master")
	git(t, host, "config", "branch.master.vscode-merge-base", "origin/master")
	write(t, host, "b.txt", "b\n")
	e.VM = &busyVM{VM: e.VM, path: ".git/config"}
	rep, err := e.Sync()
	if err != nil {
		t.Fatalf("a refused .git/config failed the pass: %v", err)
	}
	if len(rep.Unsynced) != 1 || !strings.Contains(rep.Unsynced[0], ".git/config") {
		t.Errorf("Unsynced: %v", rep.Unsynced)
	}
	if read(vmdir, "b.txt") != "b\n" {
		t.Error("the rest of the pass did not reach the VM")
	}
	if got := git(t, vmdir, "rev-parse", "master"); got != hostMaster {
		t.Errorf("the VM's master is %s, want the host's %s", got, hostMaster)
	}
	if h, v := git(t, host, "status", "--porcelain"), git(t, vmdir, "status", "--porcelain"); h != v {
		t.Errorf("git status differs: host %q, VM %q", h, v)
	}

	// both sides make the same branch: neither a conflict nor quarantined again pass after pass
	git(t, host, "branch", "same")
	git(t, vmdir, "branch", "same", hostMaster)
	before, _ := store.List()
	for range 3 {
		rep, err := e.Sync()
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Quarantined)+len(rep.Conflicts) != 0 {
			t.Errorf("withheld: %v %v", rep.Quarantined, rep.Conflicts)
		}
	}
	if after, _ := store.List(); len(after) != len(before) {
		t.Errorf("quarantine grew from %d to %d", len(before), len(after))
	}

	// an ordinary branch both sides move apart: held, the VM keeps its own, and every pass says
	// so (Diverged) until it is settled
	git(t, host, "branch", "work")
	if _, err := e.Sync(); err != nil {
		t.Fatal(err)
	}
	git(t, host, "checkout", "-q", "work")
	git(t, host, "commit", "-q", "--allow-empty", "-m", "host on work")
	git(t, host, "checkout", "-q", "master")
	git(t, vmdir, "update-ref", "refs/heads/work", git(t, vmdir, "commit-tree", "-m", "agent on work", "-p", hostMaster, hostMaster+"^{tree}"))
	agentWork := git(t, vmdir, "rev-parse", "work")
	for range 2 {
		rep, err := e.Sync()
		if err != nil {
			t.Fatal(err)
		}
		if sorted(rep.Diverged) != "work" {
			t.Errorf("Diverged: %v", rep.Diverged)
		}
	}
	if git(t, vmdir, "rev-parse", "work") != agentWork {
		t.Error("the VM's diverged branch was overwritten")
	}
	// settled by moving the host's branch to the agent's: no longer diverged
	git(t, host, "update-ref", "refs/heads/work", agentWork)
	if rep, err := e.Sync(); err != nil || len(rep.Diverged) != 0 {
		t.Errorf("after settling: %v %v", err, rep.Diverged)
	}

	// once the VM takes writes again, the config goes through and nothing is left unsynced
	e.VM = e.VM.(*busyVM).VM
	rep, err = e.Sync()
	if err != nil || len(rep.Unsynced) != 0 {
		t.Fatalf("%v %v", err, rep.Unsynced)
	}
	if !strings.Contains(read(vmdir, ".git/config"), "vscode-merge-base") {
		t.Error("the config did not reach the VM")
	}
}
