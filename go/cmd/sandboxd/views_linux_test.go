package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/daemon"
)

// TestViewMounter makes the real mounts (SANDBOX_NET_TEST=1, root): a directory of a view is bound
// read-only by what was opened, a link or a file in its place gives no mount, and replacing the
// directory with a link afterwards changes nothing.
func TestViewMounter(t *testing.T) {
	if os.Getenv("SANDBOX_NET_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("needs SANDBOX_NET_TEST=1 and root")
	}
	top := t.TempDir()
	at := func(p ...string) string { return filepath.Join(append([]string{top}, p...)...) }
	for _, d := range []string{"copy/dir", "copy/a/dir", "other", "views"} {
		os.MkdirAll(at(d), 0o755)
	}
	os.WriteFile(at("copy/dir/f"), []byte("mine"), 0o644)
	os.WriteFile(at("other/f"), []byte("another's"), 0o644)
	os.WriteFile(at("copy/file"), nil, 0o644)
	os.Symlink("../other", at("copy/link"))
	os.Symlink("a", at("copy/b"))
	m := &viewMounter{stage: at("stage")}
	if err := m.View(at("copy"), at("views/0")); err != nil {
		t.Fatal(err)
	}
	defer m.Unmount(at("views/0"))
	for _, rel := range []string{"link", "file", "missing", "b/dir", "file/x"} {
		if err := m.Dir(at("views/0"), rel, at("views/no")); !errors.Is(err, daemon.ErrNoTarget) {
			t.Errorf("%s: %v", rel, err)
		}
		if _, err := os.Lstat(at("views/no")); err == nil {
			t.Fatalf("%s: a mount point was left", rel)
		}
	}
	if err := m.Dir(at("views/0"), "dir", at("views/1")); err != nil {
		t.Fatal(err)
	}
	defer m.Unmount(at("views/1"))
	os.Rename(at("copy/dir"), at("copy/was"))
	os.Symlink("../other", at("copy/dir"))
	if b, err := os.ReadFile(at("views/1/f")); err != nil || string(b) != "mine" {
		t.Errorf("%q %v", b, err)
	}
	if err := os.WriteFile(at("views/1/new"), nil, 0o644); err == nil {
		t.Error("the directory can be written")
	}
	if err := os.WriteFile(at("copy/was/new"), nil, 0o644); err != nil {
		t.Errorf("the copy itself became read-only: %v", err)
	}
}
