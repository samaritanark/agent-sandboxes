package syncagent

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/syncproto"
)

// TestBusyTargetWrittenInPlace: a rename refused with EBUSY (a session view's read-only cover
// bound over the file) is replaced by writing into the same file, whole and with the right mode,
// both for a write and for a file sent in parts; nothing temporary is left, and a symlink or
// deletion is not forced through.
func TestBusyTargetWrittenInPlace(t *testing.T) {
	dir, root, cache, parts := rig(t)
	busy := map[string]bool{}
	rename = func(r *os.Root, from, to string) error {
		if busy[to] {
			return &os.LinkError{Op: "renameat", Old: from, New: to, Err: syscall.EBUSY}
		}
		return r.Rename(from, to)
	}
	t.Cleanup(func() { rename = func(r *os.Root, from, to string) error { return r.Rename(from, to) } })

	write := func(p string, old, data []byte, exec bool) syncproto.Header {
		base := ""
		if old != nil {
			base = syncproto.Fingerprint("file", old, false, "")
		}
		r, _ := handle(root, cache, parts, syncproto.Header{Op: syncproto.OpWrite, Path: p, Base: base, Exec: exec}, data)
		return r
	}
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("[core]\n\tbare = false\n[branch \"x\"]\n\tsomething = long enough to need truncating\n")
	if err := os.WriteFile(filepath.Join(dir, ".git/config"), old, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(filepath.Join(dir, ".git/config"))
	busy[".git/config"] = true
	data := []byte("[core]\n\tbare = false\n")
	if r := write(".git/config", old, data, true); r.Err != "" || r.FP != syncproto.Fingerprint("file", data, true, "") {
		t.Fatalf("busy write: %+v", r)
	}
	after, _ := os.Stat(filepath.Join(dir, ".git/config"))
	if got, _ := os.ReadFile(filepath.Join(dir, ".git/config")); !bytes.Equal(got, data) || !os.SameFile(before, after) || after.Mode().Perm() != 0o755 {
		t.Errorf("not written in place: %q same=%v mode=%v", got, os.SameFile(before, after), after.Mode())
	}
	if l, _ := filepath.Glob(filepath.Join(dir, ".git/.sandbox-sync-*")); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}

	// a symlink cannot go in place: the error stands
	busy["link"] = true
	if r, _ := handle(root, cache, parts, syncproto.Header{Op: syncproto.OpSymlink, Path: "link", Target: "x"}, nil); r.Err == "" {
		t.Error("a busy symlink was forced through")
	}

	// a file sent in parts
	big := bytes.Repeat([]byte("y"), syncproto.MaxBody+10)
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), []byte("small"), 0o644); err != nil {
		t.Fatal(err)
	}
	busy["big.bin"] = true
	fp, _, _ := syncproto.FingerprintReader(bytes.NewReader(big), false)
	h := syncproto.Header{Op: syncproto.OpWritePart, Path: "big.bin", FP: fp, Size: int64(len(big)), Base: syncproto.Fingerprint("file", []byte("small"), false, "")}
	if r, _ := handle(root, cache, parts, h, big[:syncproto.MaxBody]); r.Err != "" {
		t.Fatalf("first part: %+v", r)
	}
	h.Offset = int64(syncproto.MaxBody)
	if r, _ := handle(root, cache, parts, h, big[syncproto.MaxBody:]); r.Err != "" || r.FP != fp {
		t.Fatalf("last part: %+v", r)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "big.bin")); !bytes.Equal(got, big) {
		t.Error("parts not written in place")
	}
	if l, _ := filepath.Glob(filepath.Join(dir, ".sandbox-sync-*")); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}
