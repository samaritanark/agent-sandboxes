package gitindex

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func put(t *testing.T, dir, p, c string, mode os.FileMode) {
	t.Helper()
	os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
	if err := os.WriteFile(filepath.Join(dir, p), []byte(c), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, p), mode)
}

// TestClean: a file is clean only when git tracks it at stage 0 as a regular file with its mode
// and content; a directory only when it holds such files and nothing else; anything unreadable
// is not clean.
func TestClean(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			w := t.TempDir()
			if err := exec.Command("git", "init", "-q", "--object-format="+format, w).Run(); err != nil {
				t.Skipf("git cannot make a %s repository", format)
			}
			put(t, w, ".env", "canary\n", 0o644)
			put(t, w, "run.sh", "#!/bin/sh\n", 0o755)
			put(t, w, "changed", "one\n", 0o644)
			put(t, w, "modeflip", "x\n", 0o644)
			put(t, w, ".kube/config", "k\n", 0o644)
			put(t, w, ".kube/extra/c", "k2\n", 0o644)
			put(t, w, "mixed/tracked", "t\n", 0o644)
			put(t, w, "relinked.sh", "#!/bin/sh\n", 0o755) // run.sh's content, replaced by a link to it below
			put(t, w, "ita", "", 0o644)
			os.Symlink(".env", filepath.Join(w, "link"))
			gitIn(t, w, "add", "--", ".", ":!ita")
			gitIn(t, w, "commit", "-q", "-m", "c")
			gitIn(t, w, "add", "-N", "ita") // intent to add: an empty blob id, nothing staged
			os.Remove(filepath.Join(w, "relinked.sh"))
			os.Symlink("run.sh", filepath.Join(w, "relinked.sh"))
			put(t, w, "changed", "two\n", 0o644)
			os.Chmod(filepath.Join(w, "modeflip"), 0o755)
			put(t, w, "untracked", "u\n", 0o644)
			put(t, w, "mixed/untracked", "u\n", 0o644)
			os.MkdirAll(filepath.Join(w, "emptydir"), 0o755)

			c := OpenClean(w)
			defer c.Close()
			for p, want := range map[string]bool{".env": true, "run.sh": true, ".kube/config": true, "changed": false,
				"modeflip": false, "untracked": false, "link": false, "missing": false, ".git/index": false, "relinked.sh": false,
				"ita": false} {
				if got := c.File(p); got != want {
					t.Errorf("File(%s) = %v", p, got)
				}
			}
			for p, want := range map[string]bool{".kube": true, "mixed": false, "emptydir": false, ".env": false, "missing": false} {
				if got := c.Dir(p); got != want {
					t.Errorf("Dir(%s) = %v", p, got)
				}
			}
		})
	}
}

// TestCleanRefuses: no index, a malformed one, an index that is a link, or a .git that is a file
// (a linked worktree's pointer) leaves nothing clean.
func TestCleanRefuses(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	w := t.TempDir()
	gitIn(t, w, "init", "-q")
	put(t, w, ".env", "canary\n", 0o644)
	gitIn(t, w, "add", ".env")
	if c := OpenClean(w); !c.File(".env") {
		t.Fatal("the fixture is not clean")
	}
	idx := filepath.Join(w, ".git", "index")
	good, _ := os.ReadFile(idx)
	for name, setup := range map[string]func(){
		"malformed": func() { os.WriteFile(idx, append([]byte(nil), good[:len(good)-1]...), 0o644) },
		"link": func() { // inside the work tree, so os.Root would follow it
			os.WriteFile(filepath.Join(w, "elsewhere"), good, 0o644)
			os.Remove(idx)
			os.Symlink("../elsewhere", idx)
		},
		"missing": func() { os.Remove(idx) },
	} {
		os.Remove(idx)
		os.WriteFile(idx, good, 0o644)
		setup()
		c := OpenClean(w)
		if c.File(".env") || c.Dir(".") {
			t.Errorf("%s: still clean", name)
		}
		c.Close()
	}
	// a .git that is a link, even within the work tree, is not followed
	os.Remove(idx)
	os.WriteFile(idx, good, 0o644)
	lw := t.TempDir()
	put(t, lw, ".env", "canary\n", 0o644)
	if out, err := exec.Command("cp", "-a", filepath.Join(w, ".git"), filepath.Join(lw, "real.git")).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %s", err, out)
	}
	if c := OpenClean(filepath.Join(lw)); c.File(".env") {
		t.Error("clean with no .git") // real.git alone is not the work tree's git
	}
	os.Symlink("real.git", filepath.Join(lw, ".git"))
	if c := OpenClean(lw); c.File(".env") {
		t.Error("followed a .git link")
	}
	// a .git file (linked worktree) is not followed
	wt := t.TempDir()
	put(t, wt, ".env", "canary\n", 0o644)
	put(t, wt, ".git", "gitdir: "+filepath.Join(w, ".git")+"\n", 0o644)
	if c := OpenClean(wt); c.File(".env") {
		t.Error("followed a .git file")
	}
	if c := OpenClean(filepath.Join(w, "nope")); c.File(".env") {
		t.Error("a missing work tree")
	}
}
