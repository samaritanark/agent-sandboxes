//go:build linux

package syncagent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/syncproto"
)

// TestBusyRealMount reproduces the session view for real (root only, so it runs in the VM): the
// copy is bound on a view, the view's .git/config is covered read-only by a bind of itself, and
// the host's write to the copy's .git/config, which a rename cannot replace, still lands.
func TestBusyRealMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for bind mounts")
	}
	base := t.TempDir()
	copyDir, view := filepath.Join(base, "copy"), filepath.Join(base, "view")
	for _, d := range []string{filepath.Join(copyDir, ".git"), view} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := []byte("old config\n")
	cfg := filepath.Join(copyDir, ".git/config")
	if err := os.WriteFile(cfg, old, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(copyDir, view, "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer syscall.Unmount(view, syscall.MNT_DETACH)
	vcfg := filepath.Join(view, ".git/config")
	if err := syscall.Mount(vcfg, vcfg, "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer syscall.Unmount(vcfg, syscall.MNT_DETACH)
	if err := syscall.Mount("", vcfg, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(copyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	data := []byte("new config\n")
	r, _ := handle(root, &syncproto.FPCache{}, &partial{}, syncproto.Header{Op: syncproto.OpWrite, Path: ".git/config",
		Base: syncproto.Fingerprint("file", old, false, "")}, data)
	if r.Err != "" {
		t.Fatalf("write: %s", r.Err)
	}
	if got, _ := os.ReadFile(vcfg); string(got) != string(data) {
		t.Errorf("the view sees %q", got)
	}
}
