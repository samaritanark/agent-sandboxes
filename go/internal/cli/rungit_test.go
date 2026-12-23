package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// TestLaunchGitIdentity (P-17): a session gets the host's git identity as a read-only system
// configuration, each repository its own where it has one, and real git reads it so; the image's
// global configuration and a repository's own settings take precedence.
func TestLaunchGitIdentity(t *testing.T) {
	launch := func(identity string, repos ...string) (*sessionspec.Spec, map[string][]byte, string, string) {
		t.Helper()
		e, fs, home := launchEnv(t)
		stubScanner(t, home)
		args := []string{"run", "--tier", "2", "--i-accept-unvetted-repo"}
		for _, r := range repos {
			p := filepath.Join(home, r)
			os.MkdirAll(p, 0o755)
			if out, err := exec.Command("git", "-C", p, "init", "-q", "--template=").CombinedOutput(); err != nil {
				t.Skipf("git: %v %s", err, out)
			}
			args = append(args, "--repo", p)
		}
		if len(repos) == 0 {
			args = []string{"run"}
		}
		e.Launch.WorkspaceCopy = func(r string) (string, error) {
			return sessionspec.WorkspaceStore + "/" + map[bool]string{true: "0011223344556677", false: "8899aabbccddeeff"}[filepath.Base(r) == "one"], nil
		}
		old := e.Getenv
		e.Getenv = func(k string) string {
			if k == GitIdentityEnv {
				return identity
			}
			if old == nil {
				return ""
			}
			return old(k)
		}
		var wrote map[string][]byte
		e.Launch.WriteGitConfig = func(_ string, f map[string][]byte) error { wrote = f; return nil }
		var out, errb bytes.Buffer
		if rc := Run(args, e, &out, &errb); rc != 0 || len(fs.started) != 1 {
			t.Fatalf("%d\n%s\n%s", rc, out.String(), errb.String())
		}
		if err := fs.started[0].Validate(sessionspec.Options{}); err != nil {
			t.Errorf("sandboxd refuses it: %v", err)
		}
		return fs.started[0], wrote, out.String(), errb.String()
	}

	sp, files, out, _ := launch(`{"name":"A \"B\" \\C","email":"me@work.example","repos":{"two":{"name":"A","email":"me@public.example"},"gone":{"email":"x@y"}}}`, "one", "two")
	mounted, set := false, false
	for _, m := range sp.Mounts {
		mounted = mounted || m == sessionspec.Mount{Kind: sessionspec.AgentConfig, Source: sessionspec.SessionStore + "/" + sp.ID + "/git", Target: GitConfigDir, ReadOnly: true}
	}
	for _, v := range sp.Env {
		set = set || v == sessionspec.EnvVar{Name: "GIT_CONFIG_SYSTEM", Value: GitConfigDir + "/config"}
	}
	if !mounted || !set || len(files) != 2 || !strings.Contains(out, `==> git: commits in the session are made as A "B" \C <me@work.example> (1 of its repositories`) {
		t.Errorf("mounted %v, set %v, files %q\n%s", mounted, set, files, out)
	}

	// the files as git reads them, with the guest's directories moved under a temporary one
	if _, err := exec.LookPath("git"); err == nil {
		root, _ := filepath.EvalSymlinks(t.TempDir())
		for name, b := range files {
			s := strings.ReplaceAll(strings.ReplaceAll(string(b), GitConfigDir, root), "gitdir:/workspace", "gitdir:"+root+"/workspace")
			os.WriteFile(filepath.Join(root, name), []byte(s), 0o600)
		}
		global := filepath.Join(root, "global")
		os.WriteFile(global, []byte("[filter \"lfs\"]\n\trequired = true\n"), 0o600)
		git := func(dir string, args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_SYSTEM="+filepath.Join(root, "config"), "GIT_CONFIG_GLOBAL="+global)
			b, _ := cmd.CombinedOutput()
			return strings.TrimSpace(string(b))
		}
		one, two := filepath.Join(root, "workspace", "one"), filepath.Join(root, "workspace", "two")
		for _, r := range []string{one, two} {
			os.MkdirAll(r, 0o755)
			git(r, "init", "-q", "--template=")
		}
		check := func(dir, key, want string) {
			t.Helper()
			if got := git(dir, "config", "--get", key); got != want {
				t.Errorf("%s in %s: %q, want %q", key, filepath.Base(dir), got, want)
			}
		}
		check(one, "user.name", `A "B" \C`)
		check(one, "user.email", "me@work.example")
		check(two, "user.name", "A")
		check(two, "user.email", "me@public.example")
		check(two, "filter.lfs.required", "true")
		git(two, "config", "user.email", "own@repo.example")
		check(two, "user.email", "own@repo.example")
	}

	// none from the host, or an unreadable one: no mount, and the launch goes on
	for _, id := range []string{"", "{", `{"name":"a\nb","email":""}`} {
		sp, files, _, errs := launch(id)
		if files != nil || len(sp.Mounts) != 2 || strings.Contains(errs, "git identity") != (id == "{") {
			t.Errorf("%q: %q %+v %s", id, files, sp.Mounts, errs)
		}
	}
}
