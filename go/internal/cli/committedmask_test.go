package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

// TestSpecCommittedMasks: the mask stands aside for what git tracks unchanged in the copy (a
// committed canary .env, a .kube directory of committed files) and stays over the rest (a changed
// tracked file, an untracked one); legacy masks every one.
func TestSpecCommittedMasks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	e := fixtureEnv("full", home, "", nil)
	cp := filepath.Join(home, "copies", "0123456789abcdef")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = cp
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	put := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(cp, p)), 0o755)
		os.WriteFile(filepath.Join(cp, p), []byte(c), 0o644)
	}
	os.MkdirAll(cp, 0o755)
	run("init", "-q", "--template=")
	put(".env", "canary\n")
	put(".npmrc", "registry=x\n")
	put(".kube/config", "k\n")
	run("add", ".")
	run("commit", "-q", "-m", "c")
	put(".npmrc", "registry=x\n//token=changed\n")
	put(".env.local", "untracked\n")

	masks := func() string {
		c := &cmdCtx{env: e}
		s := LaunchSpec{Agent: "claude", Tier: "2", Name: "app/claude", Repos: []string{"/host/code/app"}}
		spec, err := c.buildSpec(s, SessionRecord{ID: "ses-20261210-120000-ab12", PodName: "sandbox-app-claude-ab12"},
			SpecInputs{Image: "docker.io/library/sandbox" + testDigest, WorkspaceCopy: func(string) (string, error) { return cp, nil }})
		if err != nil {
			t.Fatal(err)
		}
		var ms []string
		for _, m := range spec.Mounts {
			if strings.HasPrefix(string(m.Kind), "mask") {
				ms = append(ms, string(m.Kind)+" "+strings.TrimPrefix(m.Target, "/workspace/"))
			}
		}
		return strings.Join(ms, ", ")
	}
	if got, want := masks(), "mask-file .env, mask-file .env.local, mask-file .npmrc, mask-dir .kube"; got != want {
		t.Errorf("legacy masks %q, want %q", got, want)
	}
	defer deviation.Force(deviation.CommittedMasks)()
	if got, want := masks(), "mask-file .env.local, mask-file .npmrc"; got != want {
		t.Errorf("masks %q, want %q", got, want)
	}
}

// TestCheckCommittedMasks: sandbox check names a finding in a masked file git tracks unchanged,
// as the launch gate does, instead of passing over it.
func TestCheckCommittedMasks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	defer deviation.Force(deviation.CommittedMasks)()
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(tmp, "repo")
	os.MkdirAll(repo, 0o755)
	for _, args := range [][]string{{"init", "-q", "--template="}, {"add", ".env"}, {"commit", "-q", "-m", "c"}} {
		if args[0] == "add" {
			os.WriteFile(filepath.Join(repo, ".env"), []byte("aws_access_key_id=canary\n"), 0o644)
		}
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	stub, _ := filepath.Abs(filepath.Join("..", "gate", "testdata", "scan", "stub"))
	scen := filepath.Join(tmp, "scen")
	os.MkdirAll(scen, 0o755)
	os.WriteFile(filepath.Join(scen, "ws.json"), []byte(`[{"File":"@REPO@/.env","RuleID":"aws-access-token","StartLine":1,"StartColumn":1,"EndColumn":5,"Match":"REDACTED"}]`), 0o644)
	t.Setenv("PATH", stub+":"+os.Getenv("PATH"))
	t.Setenv("STUB_ROOT", tmp)
	t.Setenv("STUB_LOG", filepath.Join(tmp, "stub.log"))
	t.Setenv("STUB_SCEN", scen)
	e := fixtureEnv("full", tmp, "", nil)
	var out, errb strings.Builder
	Run([]string{"check", repo}, e, &out, &errb)
	for _, w := range []string{"COMMITTED: .env:aws-access-token:1", "1 finding(s) in masked files git tracks unchanged"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("check lacks %q:\n%s\n%s", w, out.String(), errb.String())
		}
	}
}
