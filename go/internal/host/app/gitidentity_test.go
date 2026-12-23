package app

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGitIdentityEnv: a launch carries the operator's git name and email, a repository's own where
// a conditional include or its own configuration gives another, and nothing else of the
// configuration; unusable values are left out.
func TestGitIdentityEnv(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	global := filepath.Join(dir, "gitconfig")
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(repo string, args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	work, public := filepath.Join(dir, "work"), filepath.Join(dir, "public")
	for _, r := range []string{work, public} {
		os.Mkdir(r, 0o755)
		git(r, "init", "-q", "--template=")
	}
	a := &app{ctx: context.Background()}

	write(global, "")
	if env := a.gitIdentityEnv([]string{work}); env != nil {
		t.Errorf("no identity: %q", env)
	}
	git(public, "remote", "add", "origin", "https://example.com/o/r.git")
	write(filepath.Join(dir, "other"), "[user]\n\temail = me@public.example\n")
	write(global, "[user]\n\tname = \"A \\\"B\\\" C\"\n\temail = me@work.example\n\tsigningkey = SECRETISH\n"+
		"[includeIf \"hasconfig:remote.*.url:https://example.com/**\"]\n\tpath = other\n")
	want := GitIdentityEnv + `={"name":"A \"B\" C","email":"me@work.example","repos":{"public":{"name":"A \"B\" C","email":"me@public.example"}}}`
	if env := a.gitIdentityEnv([]string{work, public}); len(env) != 1 || env[0] != want {
		t.Errorf("got  %q\nwant %q", env, want)
	}
	if env := a.gitIdentityEnv(nil); len(env) != 1 || env[0] != GitIdentityEnv+`={"name":"A \"B\" C","email":"me@work.example"}` {
		t.Errorf("no repositories: %q", env)
	}
	// a name git would refuse, or that would not stay on one line
	write(global, "[user]\n\tname = \"x\\ny\"\n\temail = \"<me@work.example>\"\n")
	if env := a.gitIdentityEnv(nil); env != nil {
		t.Errorf("unusable values: %q", env)
	}
}
