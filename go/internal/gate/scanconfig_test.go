package gate

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/config"
	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

var configPath = regexp.MustCompile(`(?m)^  '''(.*)''',$`)

// TestScanConfigEscaped: a dependency directory's name excludes that directory and nothing else,
// whatever it is.
func TestScanConfigEscaped(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	repo := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("node_modules/\n"), 0o644)
	os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte("vendor/\n"), 0o644)
	hostile := []string{"x''','','''y/node_modules", "x''','''','','''/node_modules", "a\nb/node_modules", "vendor"}
	plain := []string{"it's/node_modules", "web/node_modules", "a.b/node_modules"}
	for _, d := range append(append([]string{}, hostile...), plain...) {
		os.MkdirAll(filepath.Join(repo, d), 0o755)
		os.WriteFile(filepath.Join(repo, d, "f"), nil, 0o644)
	}
	e := config.Env{UserConfig: filepath.Join(repo, "none")}
	defer deviation.Force(deviation.RawPathNames)()
	defer deviation.Force(deviation.ScanConfigEscaped)()
	cfg := LeakscanConfig(e, repo)
	ms := configPath.FindAllStringSubmatch(cfg, -1)
	if strings.Count(cfg, "'") != 6*len(ms) || strings.Count(cfg, "\n") != 7+len(ms)-1 {
		t.Fatalf("the config's strings are not one to a line:\n%s", cfg)
	}
	excluded := func(p string) bool {
		for _, m := range ms {
			if regexp.MustCompile(m[1]).MatchString(p) {
				return true
			}
		}
		return false
	}
	for _, d := range plain {
		if !excluded(d + "/f") {
			t.Errorf("%s is scanned:\n%s", d, cfg)
		}
	}
	for _, p := range []string{"terraform.tfvars", "aXb/node_modules/f", "vendor/f", "a\nb/node_modules/f", ".secrets.baseline.bak"} {
		if excluded(p) {
			t.Errorf("%q is not scanned:\n%s", p, cfg)
		}
	}

	// and as the real scanner reads it, where there is one
	if _, err := exec.LookPath("betterleaks"); err != nil || CheckScanner() != nil {
		t.Log("no betterleaks: its reading of the config is not checked")
		return
	}
	os.WriteFile(filepath.Join(repo, "terraform.tfvars"), []byte("token = \"ghp_"+"Kx7Qm2Vb9Zt4Lw8Rn3Yc6Hd1Js5Fg0PaTeUi\"\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "web/node_modules/f"), []byte("token = \"ghp_"+"Kx7Qm2Vb9Zt4Lw8Rn3Yc6Hd1Js5Fg0PaTeUj\"\n"), 0o644)
	rows := ScanRepoSecrets(e, repo, "", nil)
	if len(rows) != 1 || !strings.HasPrefix(rows[0], "no\tterraform.tfvars\tgithub-pat\t") {
		t.Errorf("betterleaks: %q", rows)
	}
}

func TestScanFailsClosed(t *testing.T) {
	e, repo, _ := scannerEnv(t)
	refused := func(repo string) bool {
		rows := ScanRepoSecrets(e, repo, "", nil)
		return len(rows) == 1 && strings.HasPrefix(rows[0], "error\t")
	}
	ign := filepath.Join(repo, config.RepoIgnoreName)
	os.WriteFile(ign, []byte(`\abs\x.tf:r:1`+"\n"), 0o644)
	if refused(repo) || refused(repo+"/none") {
		t.Fatal("legacy: neither was refused")
	}
	defer deviation.Force(deviation.ScanFailsClosed)()
	for _, l := range []string{`\abs\x.tf:r:1`, `..\x.tf:r:1`, `a\..\..\x.tf:r:1`} {
		os.WriteFile(ign, []byte(l+"\n"), 0o644)
		if !refused(repo) {
			t.Errorf("%s: not refused", l)
		}
	}
	os.WriteFile(ign, []byte(`a\x.tf:r:1`+"\n"), 0o644)
	if refused(repo) {
		t.Error("a relative entry was refused")
	}
	if !refused(repo + "/none") {
		t.Error("a repository that is not there is clean")
	}
	if !reportIsEmpty([]byte("[]\n")) || reportIsEmpty([]byte(`[{}]`)) {
		t.Error("reportIsEmpty")
	}
	full := e
	full.TmpDir = filepath.Join(e.TmpDir, "none")
	if _, err := writeConfig(full, repo, "x-"); err == nil {
		t.Error("a config that was not written")
	}
}

// TestScanNestedGitConfigs: a credential in any git configuration under the repository is found,
// not only in .git/config.
func TestScanNestedGitConfigs(t *testing.T) {
	repo := t.TempDir()
	for _, f := range []string{".git/config", ".git/HEAD", ".git/modules/a/config", ".git/modules/a/HEAD", ".git/modules/a/modules/b/config", ".git/worktrees/w/config.worktree",
		"sub/.git/config", ".git/objects/config", ".git/modules/objects/config", "docs/config", "x/.GIT/config"} {
		os.MkdirAll(filepath.Join(repo, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(repo, f), []byte("[x]\n"), 0o644)
	}
	got, err := gitConfigs(repo)
	want := ".git/config .git/modules/a/config .git/modules/a/modules/b/config .git/modules/objects/config .git/worktrees/w/config.worktree sub/.git/config x/.GIT/config"
	if err != nil || strings.Join(got, " ") != want {
		t.Errorf("%v\n got %s\nwant %s", err, strings.Join(got, " "), want)
	}
	// through the scan, with a scanner that finds something in every file it is given
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "betterleaks"), []byte(`#!/bin/sh
if [ "$1" = version ]; then echo 1.10.0; exit 0; fi
for a; do case "$prev" in --report-path|-r) out=$a;; esac; prev=$a; [ -f "$a" ] && case "$a" in */config|*/config.worktree) f=$a;; esac; done
if [ -n "$f" ]; then printf '[{"File":"%s","RuleID":"r","StartLine":1,"StartColumn":1,"EndColumn":2,"Match":"m"}]' "$f" > "$out"; exit 1; fi
printf '[]' > "$out"
`), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	defer deviation.Force(deviation.ScanNestedGitConfigs)()
	n := 0
	for _, l := range ScanRepoSecrets(config.Env{UserConfig: filepath.Join(repo, "none"), TmpDir: t.TempDir()}, repo, "", nil) {
		if strings.HasPrefix(l, "gitconfig\t") {
			n++
		} else {
			t.Errorf("%q", l)
		}
	}
	if n != 7 {
		t.Errorf("%d configurations reported", n)
	}
}
