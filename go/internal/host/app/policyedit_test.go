package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// editTransport is the VM for a command that adds a line to the copy's .betterleaksignore.
type editTransport struct {
	vetTransport
	saw string // the file as the command found it
}

func (f *editTransport) Run(ctx context.Context, ep driver.SSHEndpoint, argv []string, stdin io.Reader, stdout, stderr io.Writer, tty bool) (int, error) {
	if i := indexOf(argv, "exceptions"); i >= 0 {
		p := filepath.Join(f.vmdir, ".betterleaksignore")
		b, _ := os.ReadFile(p)
		f.saw = string(b)
		os.WriteFile(p, append(b, "new:r:2\x1b[8m\n"...), 0o644)
		return 0, nil
	}
	return f.vetTransport.Run(ctx, ep, argv, stdin, stdout, stderr, tty)
}

// TestPolicyEdit: `exceptions add` starts from the host's file, not an agent's version of it, and
// its change reaches the checkout only once the operator agrees; otherwise it stays held.
func TestPolicyEdit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("host paths are POSIX paths the VM mirrors; v3 does not run sessions from a Windows host yet")
	}
	repo, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	hostFile, vmFile := filepath.Join(repo, ".betterleaksignore"), filepath.Join(vmdir, ".betterleaksignore")
	os.WriteFile(hostFile, []byte("old:r:1\n"), 0o644)
	tr := &editTransport{vetTransport: vetTransport{agentTransport: agentTransport{vmdir: vmdir}}}
	add := func(reply string, tty bool) string {
		t.Helper()
		var out bytes.Buffer
		env := Env{Driver: &driver.Mock{State: driver.Running}, Transport: tr, Stdin: strings.NewReader(reply), StdinTTY: tty,
			Stdout: &out, Stderr: &out, StateDir: state}
		if rc := Run(context.Background(), []string{"exceptions", "add", "--repo", repo, "new:r:2"}, env); rc != 0 {
			t.Fatalf("%d\n%s", rc, out.String())
		}
		return out.String()
	}
	files := func() string {
		h, _ := os.ReadFile(hostFile)
		v, _ := os.ReadFile(vmFile)
		return string(h) + "|" + string(v)
	}
	add("n\n", true)
	os.WriteFile(vmFile, []byte("agent:r:9\n"), 0o644)
	for _, c := range []struct {
		reply string
		tty   bool
	}{{"n\n", true}, {"", true}, {"y\n", false}} {
		out := add(c.reply, c.tty)
		if tr.saw != "old:r:1\n" || files() != "old:r:1\n|old:r:1\n" || !strings.Contains(out, "sandbox sync review --apply ") ||
			!strings.Contains(out, "new:r:2") || strings.Contains(out, "agent:r:9") || strings.Contains(out, "\x1b") {
			t.Errorf("%+v: saw %q, files %q\n%s", c, tr.saw, files(), out)
		}
	}
	if add("y\n", true); files() != "old:r:1\nnew:r:2\x1b[8m\n|old:r:1\nnew:r:2\x1b[8m\n" {
		t.Errorf("agreed: %q", files())
	}
}

func TestPolicyEditArgs(t *testing.T) {
	repo := t.TempDir()
	os.Mkdir(filepath.Join(repo, ".git"), 0o755)
	a := &app{}
	for _, c := range []struct {
		args string
		want bool
	}{
		{"mask add --repo R x", true}, {"mask add x --repo=R", true}, {"exceptions add --repo R/ a:b:1", true}, {"exceptions migrate --repo R", true},
		{"mask list --repo R", false}, {"exceptions list --repo R", false}, {"mask add --repo R --help", false}, {"mask", false},
		{"mask add --repo", false}, {"mask add --repo rel x", false}, {"mask add --repo R/none x", false}, {"run --repo R", false},
	} {
		if got := a.policyEdit(strings.Fields(strings.ReplaceAll(c.args, "R", repo))); (got == repo) != c.want || !c.want && got != "" {
			t.Errorf("%s: %q", c.args, got)
		}
	}
}

// TestOwnPolicyFiles runs the launch script's step: permissions an agent took away come back (they
// hide a file from its scan, not from the gates), and a link is not followed. Live passes skip it.
func TestOwnPolicyFiles(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs POSIX permissions, and not root")
	}
	bin, ws, outside := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "f")
	log := filepath.Join(bin, "log")
	os.WriteFile(filepath.Join(bin, "chown"), []byte("#!/bin/sh\necho \"$@\" >> '"+log+"'\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "runuser"), []byte("#!/bin/sh\nshift 3\nexec \"$@\"\n"), 0o755)
	os.Mkdir(filepath.Join(ws, ".sandbox"), 0o755)
	os.WriteFile(filepath.Join(ws, ".sandbox", "config.yaml"), nil, 0)
	os.Chmod(filepath.Join(ws, ".sandbox"), 0)
	os.WriteFile(outside, nil, 0o644)
	os.Symlink(outside, filepath.Join(ws, ".gitleaksignore"))
	cmd := exec.Command("sh", "-c", "set -e; "+ownPolicyFiles+"echo done", ws)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "done\n" {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := os.ReadFile(filepath.Join(ws, ".sandbox", "config.yaml")); err != nil {
		t.Error(err)
	}
	b, _ := os.ReadFile(log)
	if s := string(b); strings.Count(s, "-hR "+SyncUser+":"+SyncUser+" ") != 2 || strings.Contains(s, "betterleaksignore") {
		t.Errorf("chown: %s", s)
	}
}

// TestLaunchRestoresPolicy: a sync outside a session restores the policy files, and says so; the
// session's own passes do not.
func TestLaunchRestoresPolicy(t *testing.T) {
	repo, vmdir, state := t.TempDir(), t.TempDir(), t.TempDir()
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	tr := &agentTransport{vmdir: vmdir}
	var out bytes.Buffer
	a := &app{env: Env{Transport: tr, StateDir: state, Stdout: &out, Stderr: &out}, ctx: context.Background()}
	a.syncAndMirror(driver.SSHEndpoint{}, []string{repo})
	f := filepath.Join(vmdir, ".betterleaksignore")
	os.WriteFile(f, []byte("s:r:1\n"), 0o644)
	a.startLiveSync(driver.SSHEndpoint{}, []string{repo}).finish()
	if _, err := os.Stat(f); err != nil {
		t.Error("a live pass took the agent's file away")
	}
	if held, _ := (&syncgate.Store{Dir: filepath.Join(state, "quarantine")}).List(); len(held) != 1 {
		t.Errorf("held %v", held)
	}
	a.syncAndMirror(driver.SSHEndpoint{}, []string{repo})
	if _, err := os.Stat(f); err == nil || !strings.Contains(out.String(), "the VM's copy had its own .betterleaksignore; using yours.") {
		t.Errorf("next launch: %v\n%s", err, out.String())
	}
	os.Mkdir(filepath.Join(vmdir, "k"), 0o755)
	os.WriteFile(filepath.Join(repo, "k"), []byte("x\n"), 0o644)
	out.Reset()
	if a.syncAndMirror(driver.SSHEndpoint{}, []string{repo}); !strings.Contains(out.String(), "not checked, and not in the session: k") {
		t.Errorf("an unsynced file: %s", out.String())
	}
	for i, s := range tr.scripts {
		if live := strings.Contains(s, "__sync-agent") && !strings.Contains(s, "chown"); live && i < 3 {
			t.Errorf("script %d of a launch does not take the policy files: %s", i, s)
		}
	}
}

func TestVisible(t *testing.T) {
	if got := visible("+ a:r:1\x1b[2K\r\tb\u009b\u202e\n  é\n"); got != "+ a:r:1<U+001B>[2K<U+000D>\tb<U+009B><U+202E>\n  é\n" {
		t.Errorf("%q", got)
	}
}
