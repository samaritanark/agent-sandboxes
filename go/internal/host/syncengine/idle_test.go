package syncengine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/gitref"
	"github.com/samaritanark/agent-sandboxes/go/internal/syncproto"
)

// TestIdleInterval: the live sync's wait doubles while passes move nothing, up to the cap, and
// drops back to the base after a pass that moved something.
func TestIdleInterval(t *testing.T) {
	base, max := 3*time.Second, 15*time.Second
	var got []time.Duration
	w := base
	for _, moved := range []bool{false, false, false, false, true, false} {
		w = IdleInterval(w, base, max, moved)
		got = append(got, w)
	}
	want := []time.Duration{6 * time.Second, 12 * time.Second, 15 * time.Second, 15 * time.Second, 3 * time.Second, 6 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("waits %v, want %v", got, want)
		}
	}
	if IdleInterval(0, base, max, false) != base {
		t.Error("a first wait below the base")
	}
	if (Report{}).Moved() || !(Report{Ledger: []string{"x"}}).Moved() || !(Report{ToHost: []string{"a"}}).Moved() {
		t.Error("Moved")
	}
}

// TestHostGitScanCached: a second scan of an unchanged .git reads nothing again: every fingerprint
// comes from the cache (none is put, so the cache stays clean), as the work tree's do.
func TestHostGitScanCached(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	host := t.TempDir()
	git(t, host, "init", "-q", "--template=", "-b", "main")
	write(t, host, "a.txt", "a\n")
	git(t, host, "add", "a.txt")
	git(t, host, "commit", "-q", "-m", "one")
	// files changed within RacyWindow are never cached: age the whole .git
	old := time.Now().Add(-time.Hour)
	filepath.Walk(filepath.Join(host, ".git"), func(p string, _ os.FileInfo, _ error) error { return os.Chtimes(p, old, old) })
	repo, err := gitref.Open(host)
	if err != nil {
		t.Fatal(err)
	}
	hg, err := openHostGit(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer hg.Close()
	var cache syncproto.FPCache
	first := hg.scan(&cache)
	if first[".git/index"] == "" || first[".git/HEAD"] == "" {
		t.Fatalf("scan: %v", first)
	}
	if !cache.Dirty() {
		t.Fatal("the first scan cached nothing")
	}
	if err := cache.SaveFile(filepath.Join(t.TempDir(), "fp.json")); err != nil {
		t.Fatal(err)
	}
	second := hg.scan(&cache)
	if cache.Dirty() {
		t.Error("the second scan fingerprinted files again")
	}
	if len(second) != len(first) || second[".git/index"] != first[".git/index"] {
		t.Errorf("scans differ:\n%v\n%v", first, second)
	}
}
