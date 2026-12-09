package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/historysync"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

func TestHistoryKeys(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, ".sandbox")
	os.MkdirAll(state, 0o700)
	repo := filepath.Join(home, "code", "r")
	other := filepath.Join(t.TempDir(), "elsewhere")
	os.MkdirAll(repo, 0o755)
	os.MkdirAll(other, 0o755)
	var errb bytes.Buffer
	a := &app{env: Env{Home: home, StateDir: state, Stderr: &errb,
		Git: func(dir string, args ...string) (string, error) {
			return "git@GitHub.com:org/r.git", nil
		}}, ctx: context.Background()}
	resolved := func(p string) string { r, _ := filepath.EvalSymlinks(p); return filepath.ToSlash(r) }

	env, rekey := a.historyKeys([]string{repo}, "")
	want := historysync.ID(historysync.HomeIdentity("code/r"))
	if len(env) != 1 || env[0] != HistoryKeyEnv+"="+want {
		t.Errorf("home key: %q, want %s", env, want)
	}
	old, _ := syncgate.RepoID(repo)
	if len(rekey) != 1 || rekey[0] != old+":"+want {
		t.Errorf("rekey %q", rekey)
	}
	// a repository outside the home is known by its full path
	if env, _ := a.historyKeys([]string{other}, ""); env[0] != HistoryKeyEnv+"="+historysync.ID(historysync.PathIdentity(resolved(other))) {
		t.Errorf("outside the home: %q", env)
	}
	// the home itself is not below it: known by its full path
	if env, _ := a.historyKeys([]string{home}, ""); env[0] != HistoryKeyEnv+"="+historysync.ID(historysync.PathIdentity(resolved(home))) {
		t.Errorf("the home: %q", env)
	}
	// several: the sorted IDs, hashed, whatever the order
	e1, _ := a.historyKeys([]string{repo, other}, "")
	e2, _ := a.historyKeys([]string{other, repo}, "")
	if e1[0] != e2[0] || len(strings.TrimPrefix(e1[0], HistoryKeyEnv+"=")) != 32 {
		t.Errorf("set keys %q %q", e1, e2)
	}
	if env, rekey := a.historyKeys(nil, ""); env != nil || rekey != nil {
		t.Error("a launch without repositories has a key")
	}
	// a history repository: its key alone, the same as launching it by itself, whatever is beside
	// it, and the move from its VM ID alone, never the whole set's
	if env, rekey := a.historyKeys([]string{other, repo}, repo); env[0] != HistoryKeyEnv+"="+want || len(rekey) != 1 || rekey[0] != old+":"+want {
		t.Errorf("history repo: %q %q", env, rekey)
	}
	// one not among the repositories is ignored: the set's key
	if env, _ := a.historyKeys([]string{repo, other}, "/nowhere"); env[0] != e1[0] {
		t.Errorf("stray history repo: %q", env)
	}

	os.WriteFile(filepath.Join(state, "config.yaml"), []byte("history-key: remote\n"), 0o600)
	if env, _ := a.historyKeys([]string{repo}, ""); env[0] != HistoryKeyEnv+"="+historysync.ID("remote:github.com/org/r") {
		t.Errorf("remote key: %q", env)
	}
	os.WriteFile(filepath.Join(state, "config.yaml"), []byte("history-key: path # per machine\n"), 0o600)
	if env, _ := a.historyKeys([]string{repo}, ""); env[0] != HistoryKeyEnv+"="+historysync.ID(historysync.PathIdentity(resolved(repo))) {
		t.Errorf("path key: %q", env)
	}
	os.WriteFile(filepath.Join(state, "config.yaml"), []byte("history-key: bogus\n"), 0o600)
	if env, _ := a.historyKeys([]string{repo}, ""); env[0] != HistoryKeyEnv+"="+want || !strings.Contains(errb.String(), `history-key: "bogus"`) {
		t.Errorf("unknown mode: %q %s", env, errb.String())
	}
}

const hk = "0123456789abcdef"

func histFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash("claude/tier2/"+hk+"/"+rel))
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func histRead(root, rel string) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash("claude/tier2/"+hk+"/"+rel)))
	if err != nil {
		return "<none>"
	}
	return string(b)
}

// TestHistoryExchange: two machines that sync ~/.sandbox/agent-history between them, each with
// its own VM, see each other's conversations; deletions travel; a VM rebuilt gets them back.
func TestHistoryExchange(t *testing.T) {
	stateA, stateB := t.TempDir(), t.TempDir()
	vmA, vmB := t.TempDir(), t.TempDir()
	histFile(t, vmA, "projects/-workspace/a.jsonl", "started on A")
	trA := &fakeTransport{release: goodRelease, vmHistory: vmA}
	trB := &fakeTransport{release: goodRelease, vmHistory: vmB}
	var out bytes.Buffer
	sync := func(state string, tr *fakeTransport) {
		t.Helper()
		out.Reset()
		a := &app{env: Env{StateDir: state, Transport: tr, Stdout: &out, Stderr: &out}, ctx: context.Background()}
		a.syncHistory(driver.SSHEndpoint{}, false)
		if strings.Contains(out.String(), "WARNING") {
			t.Fatal(out.String())
		}
	}
	// Syncthing, between the two machines' ~/.sandbox/agent-history
	carry := func(from, to string) {
		t.Helper()
		os.RemoveAll(filepath.Join(to, HistoryDir))
		os.CopyFS(filepath.Join(to, HistoryDir), os.DirFS(filepath.Join(from, HistoryDir)))
		filepath.Walk(filepath.Join(from, HistoryDir), func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				rel, _ := filepath.Rel(from, p)
				os.Chtimes(filepath.Join(to, rel), fi.ModTime(), fi.ModTime())
			}
			return nil
		})
	}

	sync(stateA, trA)
	if got := histRead(filepath.Join(stateA, HistoryDir), "projects/-workspace/a.jsonl"); got != "started on A" {
		t.Fatalf("A's host copy: %q", got)
	}
	if !strings.Contains(out.String(), "==> Agent history: 0 file(s) to the sandbox VM, 1 to ") {
		t.Errorf("summary: %q", out.String())
	}
	// nothing changed: a quiet exchange
	sync(stateA, trA)
	if out.Len() != 0 || len(trA.histCmds) != 4 {
		t.Errorf("second exchange: %q, %d commands", out.String(), len(trA.histCmds))
	}

	carry(stateA, stateB)
	sync(stateB, trB)
	if got := histRead(vmB, "projects/-workspace/a.jsonl"); got != "started on A" {
		t.Fatalf("B's VM: %q", got)
	}
	// resumed on B: the conversation grows there, and comes back to A
	histFile(t, vmB, "projects/-workspace/a.jsonl", "started on A, continued on B")
	future := func(root string) {
		p := filepath.Join(root, filepath.FromSlash("claude/tier2/"+hk+"/projects/-workspace/a.jsonl"))
		fi, _ := os.Stat(p)
		os.Chtimes(p, fi.ModTime().Add(1e9), fi.ModTime().Add(1e9))
	}
	future(vmB)
	sync(stateB, trB)
	carry(stateB, stateA)
	sync(stateA, trA)
	if got := histRead(vmA, "projects/-workspace/a.jsonl"); got != "started on A, continued on B" {
		t.Errorf("A's VM after B: %q", got)
	}

	// the agent deletes it on A (its own cleanup): gone from A's host copy, then from B
	os.Remove(filepath.Join(vmA, filepath.FromSlash("claude/tier2/"+hk+"/projects/-workspace/a.jsonl")))
	sync(stateA, trA)
	if got := histRead(filepath.Join(stateA, HistoryDir), "projects/-workspace/a.jsonl"); got != "<none>" {
		t.Errorf("A's host copy kept a deleted file: %q", got)
	}
	carry(stateA, stateB)
	sync(stateB, trB)
	if got := histRead(vmB, "projects/-workspace/a.jsonl"); got != "<none>" {
		t.Errorf("B's VM kept a deleted file: %q", got)
	}

	// B's VM rebuilt (empty store, no base): it gets the history back, and nothing is deleted
	histFile(t, vmB, "memory/MEMORY.md", "kept")
	sync(stateB, trB)
	vmB2 := t.TempDir()
	trB2 := &fakeTransport{release: goodRelease, vmHistory: vmB2}
	sync(stateB, trB2)
	if got := histRead(vmB2, "memory/MEMORY.md"); got != "kept" {
		t.Errorf("rebuilt VM: %q", got)
	}
	if got := histRead(filepath.Join(stateB, HistoryDir), "memory/MEMORY.md"); got != "kept" {
		t.Errorf("host copy after the rebuild: %q", got)
	}
}

// TestHistoryRefusesBadState: a VM whose list names a path outside the store gets a warning and
// no exchange.
func TestHistoryRefusesBadState(t *testing.T) {
	for _, bad := range []string{`{"files":[{"p":"../../x","s":1,"m":1}],"base":[]}`, `{"files":[]}`, `{"files":[],"base":[]} x`} {
		if _, err := parseHistoryState([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	state := t.TempDir()
	tr := &fakeTransport{release: goodRelease, vmHistory: t.TempDir()}
	var out bytes.Buffer
	a := &app{env: Env{StateDir: state, Transport: tr, Stdout: io.Discard, Stderr: &out}, ctx: context.Background()}
	tr.vmBase = []byte(`[{"p":"/etc/passwd","s":1,"m":1}]`)
	a.syncHistory(driver.SSHEndpoint{}, false)
	if !strings.Contains(out.String(), "WARNING: could not sync the agents' history") || len(tr.histCmds) != 1 {
		t.Errorf("%q %v", out.String(), tr.histCmds)
	}
}

// TestHistoryRekeyNoChurn: a repository set's history kept under the VM's old key, already copied
// to the host under it, moves to the new key on both sides; nothing is deleted, guarded, or
// copied back under the old key, launch after launch.
func TestHistoryRekeyNoChurn(t *testing.T) {
	const newKey = "fedcba9876543210"
	state, vm := t.TempDir(), t.TempDir()
	for i := range 30 {
		histFile(t, vm, fmt.Sprintf("projects/-workspace/%02d.jsonl", i), "x")
	}
	tr := &fakeTransport{release: goodRelease, vmHistory: vm}
	var out bytes.Buffer
	a := &app{env: Env{StateDir: state, Transport: tr, Stdout: &out, Stderr: &out}, ctx: context.Background()}
	a.syncHistory(driver.SSHEndpoint{}, false) // the host has them under the old key
	// the fake VM's state command does not move anything: make the VM's move here, as the real one
	// does before it lists its files
	vr, _ := os.OpenRoot(vm)
	defer vr.Close()
	for launch := 0; launch < 3; launch++ {
		out.Reset()
		if err := historysync.Rekey(vr, hk, newKey, -1); err != nil && launch == 0 {
			t.Fatal(err)
		}
		a.syncHistory(driver.SSHEndpoint{}, false, hk+":"+newKey)
		if strings.Contains(out.String(), "WARNING") || strings.Contains(out.String(), "==> Agent history") {
			t.Errorf("launch %d: %q", launch, out.String())
		}
	}
	host := filepath.Join(state, HistoryDir, "claude", "tier2")
	if _, err := os.Stat(filepath.Join(host, hk)); err == nil {
		t.Error("the host kept the old key")
	}
	if _, err := os.Stat(filepath.Join(host, newKey, "projects", "-workspace", "29.jsonl")); err != nil {
		t.Error("the host did not move to the new key")
	}
	if _, err := os.Stat(filepath.Join(vm, "claude", "tier2", hk)); err == nil {
		t.Error("the old key came back to the VM")
	}
}
