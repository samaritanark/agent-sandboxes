package gate

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/config"
	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

// TestCommittedMaskedFindings: a finding in a masked file git tracks unchanged is "committed" (the
// agent can read it through git), reported without blocking and counted in the summary; one in a
// changed tracked or untracked masked file stays "yes" (hidden); legacy calls them all hidden.
func TestCommittedMaskedFindings(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	abs, _ := filepath.Abs(scanBase)
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(tmp, "repo")
	os.MkdirAll(repo, 0o755)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "--template=")
	os.WriteFile(filepath.Join(repo, ".env"), []byte("aws_access_key_id=canary\n"), 0o644)
	os.WriteFile(filepath.Join(repo, ".npmrc"), []byte("registry=x\n"), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "c")
	os.WriteFile(filepath.Join(repo, ".npmrc"), []byte("//token=local\n"), 0o644)
	os.WriteFile(filepath.Join(repo, ".env.local"), []byte("k=untracked\n"), 0o644)
	scen := filepath.Join(tmp, "scen")
	os.MkdirAll(scen, 0o755)
	f := func(file string) string {
		return `{"File":"@REPO@/` + file + `","RuleID":"aws-access-token","StartLine":1,"StartColumn":1,"EndColumn":5,"Match":"REDACTED"}`
	}
	os.WriteFile(filepath.Join(scen, "ws.json"), []byte("["+f(".env")+","+f(".npmrc")+","+f(".env.local")+"]"), 0o644)
	for _, d := range []string{"home", "tmp", "cache", "log"} {
		os.MkdirAll(filepath.Join(tmp, d), 0o755)
	}
	t.Setenv("PATH", filepath.Join(abs, "stub")+":"+os.Getenv("PATH"))
	t.Setenv("STUB_ROOT", tmp)
	t.Setenv("STUB_LOG", filepath.Join(tmp, "log", "stub"))
	t.Setenv("STUB_SCEN", scen)
	e := config.Env{Home: filepath.Join(tmp, "home"), TmpDir: filepath.Join(tmp, "tmp"), CacheDir: filepath.Join(tmp, "cache"),
		UserConfig: filepath.Join(tmp, "none.yaml")}

	classes := func() string {
		var cs []string
		for _, l := range ScanRepoSecrets(e, repo, "", nil) {
			p := strings.SplitN(l, "\t", 3)
			cs = append(cs, p[1]+"="+p[0])
		}
		return strings.Join(cs, " ")
	}
	if got := classes(); got != ".env=yes .npmrc=yes .env.local=yes" {
		t.Errorf("legacy: %s", got)
	}
	defer deviation.Force(deviation.CommittedMasks)()
	if got := classes(); got != ".env=committed .npmrc=yes .env.local=yes" {
		t.Errorf("classes: %s", got)
	}

	// the gate: reported, not blocking, counted
	var out, errb bytes.Buffer
	d := GateDeps{Out: &out, Err: &errb, Warn: func(string) {}, LoadRepoAcceptedSecrets: func(string) string { return "" },
		VettedAcceptedFingerprints: func(string, string) string { return "" }, ExceptionsFromCommit: func() bool { return false },
		Scan: func(r, a string) []string { return ScanRepoSecrets(e, r, a, nil) }}
	rc, summary := SecretGateRepos(d, "false", "false", "false", []string{repo})
	if rc != 0 || summary != "no unmasked secrets besides 1 committed (masked=2, committed=1, encrypted=0, accepted=0, source=working-copy)" {
		t.Errorf("rc %d summary %q\n%s%s", rc, summary, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "1 secret finding(s) are in masked files git tracks unchanged: git already holds that content, so the agent WILL read these.") ||
		!strings.Contains(out.String(), "betterleaks: no unmasked secrets besides the 1 committed above.") || strings.Contains(out.String(), "betterleaks: no unmasked secrets.\n") {
		t.Errorf("out:\n%s", out.String())
	}
}
