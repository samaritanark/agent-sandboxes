package syncgate

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestRepoHostExec: files in the repository that the host's git runs or reads settings from are
// found, whatever they are called, and a VM change to one is held.
func TestRepoHostExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	repo := gitRepo(t)
	put := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, p)), 0o755)
		os.WriteFile(filepath.Join(repo, p), []byte(s), 0o755)
	}
	for _, p := range []string{"scripts/pre-commit", "scripts/real", "tools/clean.sh", "tools/mon", "tools/diff.sh", "tools/al.sh", "docs/a.md", "name"} {
		put(p, "x\n")
	}
	put("cfg/included", "[include]\n\tpath = nested\n[user]\n\tname = name\n")
	put("cfg/nested", "[alias]\n\tx = !./tools/al.sh --all\n")
	os.MkdirAll(filepath.Join(repo, ".git/hooks"), 0o755)
	os.Symlink("../../scripts/pre-commit", filepath.Join(repo, ".git/hooks/pre-commit"))
	os.Symlink(filepath.Join(repo, "scripts/hop"), filepath.Join(repo, ".git/hooks/pre-push"))
	os.Symlink("real", filepath.Join(repo, "scripts/hop"))
	os.Symlink("../../scripts/missing", filepath.Join(repo, ".git/hooks/post-checkout"))
	for k, v := range map[string]string{"include.path": "../cfg/included", "includeIf.onbranch:x.path": "../cfg/later",
		"core.fsmonitor": "tools/mon", "filter.f.clean": "sh ./tools/clean.sh %f", "filter.f.smudge": "tools/later -x", "diff.external": filepath.Join(repo, "tools/diff.sh"), "core.editor": "vi"} {
		if out, err := exec.Command("git", "-C", repo, "config", k, v).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", k, err, out)
		}
	}
	got, err := RepoHostExec(repo)
	want := "cfg/included cfg/later cfg/nested scripts/hop scripts/missing scripts/pre-commit scripts/real tools/al.sh tools/clean.sh tools/diff.sh tools/later tools/mon"
	if err != nil || strings.Join(got, " ") != want {
		t.Errorf("%v\n got %s\nwant %s", err, strings.Join(got, " "), want)
	}
	r := Repo{HostExec: got}
	for p, c := range map[string]Class{"scripts/real": Quarantine, "scripts/missing": Quarantine, "scripts": Apply, "scripts/other": Apply, "docs/a.md": Apply, "cfg/later": Quarantine} {
		if k, _ := Classify(p, linux, r); k != c {
			t.Errorf("%s: %v", p, k)
		}
	}
	// a hooks directory reached through links
	os.Symlink("scripts", filepath.Join(repo, "hk"))
	setHooks(t, repo, "hk")
	os.Symlink("../docs/a.md", filepath.Join(repo, "scripts/commit-msg"))
	if got, err = RepoHostExec(repo); err != nil || !strings.Contains(" "+strings.Join(got, " ")+" ", " hk ") || !strings.Contains(strings.Join(got, " "), "docs/a.md") {
		t.Errorf("%v %v", got, err)
	}
	// not a repository: nothing to run
	if got, err := RepoHostExec(t.TempDir()); err != nil || len(got) != 0 {
		t.Errorf("%v %v", got, err)
	}
	os.WriteFile(filepath.Join(repo, ".git/config"), []byte("[broken\n"), 0o644)
	if _, err := RepoHostExec(repo); err == nil {
		t.Error("an unreadable configuration did not fail")
	}
}

// TestEmbeddedRepository: a directory git would take for a repository with no .git in its path
// cannot be made, or changed where the host has one.
func TestEmbeddedRepository(t *testing.T) {
	repo := gitRepo(t)
	os.MkdirAll(filepath.Join(repo, "fix/bare.git/objects"), 0o755)
	os.WriteFile(filepath.Join(repo, "fix/bare.git/HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	a := &Applier{Repo: repo, Host: linux}
	outs, err := a.Apply([]Change{{Path: "d/HEAD", Data: []byte("ref: refs/heads/x\n")}, {Path: "d/HEAD", Op: OpSymlink, Target: "x"},
		{Path: "d/config", Data: []byte("ok")}, {Path: "fix/bare.git/config", Data: []byte("[core]\n\tfsmonitor = x\n")},
		{Path: "fix/bare.git/hooks/post-checkout", Data: []byte("x"), Exec: true}, {Path: "fix/other", Data: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, false, true, false, false, true} {
		if outs[i].Applied != want {
			t.Errorf("%+v", outs[i])
		}
	}
}

// TestChainedLinks: no sequence of links that each stay inside leads out together.
func TestChainedLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	repo := gitRepo(t)
	a := &Applier{Repo: repo, Host: linux}
	os.MkdirAll(filepath.Join(repo, "x"), 0o755)
	os.MkdirAll(filepath.Join(repo, "d1/d2"), 0o755)
	outs, _ := a.Apply([]Change{{Path: "d1/d2/b", Op: OpSymlink, Target: "../../x"}, {Path: "d1/d2/a", Op: OpSymlink, Target: "b/../../../y"},
		{Path: "d1/c", Op: OpSymlink, Target: "../x/"}, {Path: "d1/e", Op: OpSymlink, Target: "./f"}})
	for i, want := range []bool{true, false, true, false} {
		if outs[i].Applied != want {
			t.Errorf("%+v", outs[i])
		}
	}
	if err := a.ApplyApproved(Change{Path: "d1/d2/a", Op: OpSymlink, Target: "b/../../../y"}); err == nil {
		t.Error("approved out of the repository")
	}
}

// TestAttributesCarriageReturn: git ends a word at a carriage return anywhere in the line.
func TestAttributesCarriageReturn(t *testing.T) {
	for _, s := range []string{"*.c\rfilter=evil\n", "\r*.c filter=evil\n", "*.c text\rfilter=evil\r\n", "\ufeff[attr]m\rfilter=evil\n"} {
		if CheckAttributes(nil, []byte(s)) == nil {
			t.Errorf("%q passed", s)
		}
	}
	if err := CheckAttributes(nil, []byte("*.c text\r\n*.png binary\r\n")); err != nil {
		t.Error(err)
	}
}
