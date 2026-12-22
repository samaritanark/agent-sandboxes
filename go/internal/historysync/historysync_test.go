package historysync

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

const k = "0123456789abcdef"

func e(p string, s, m int64) Entry {
	return Entry{Path: "claude/tier2/" + k + "/" + p, Size: s, MTime: m}
}

func names(ps []string) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, filepath.Base(p))
	}
	return out
}

func TestValidPath(t *testing.T) {
	for p, want := range map[string]bool{
		"claude/tier2/" + k + "/projects/-workspace/a.jsonl":      true,
		"codex/tier3/" + k + "/2026/11/30/r.jsonl":                true,
		"claude/tier1/" + k + "/a":                                false,
		"claude/tier2/" + k:                                       false,
		"claude/tier2/XYZ/a":                                      false,
		"Claude/tier2/" + k + "/a":                                false,
		"claude/tier2/" + k + "/../a":                             false,
		"claude/tier2/" + k + "/./a":                              false,
		"claude/tier2/" + k + "//a":                               false,
		"claude/tier2/" + k + "/a:b":                              false,
		"claude/tier2/" + k + "/a\\b":                             false,
		"claude/tier2/" + k + "/a\nb":                             false,
		"claude/tier2/" + k + "/a.sync-conflict-20261130-1.jsonl": false,
		"claude/tier2/" + k + "/.syncthing.a.tmp":                 false,
		"claude/tier2/" + k + "/" + tmpPrefix + "x":               false,
		"claude/tier2/" + k + "/a.":                               false,
		"/claude/tier2/" + k + "/a":                               false,
		DeleteList:                                                false,
	} {
		if got := ValidPath(p); got != want {
			t.Errorf("ValidPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestReconcile(t *testing.T) {
	host := []Entry{
		e("same", 10, 100),
		e("hostnewer", 20, 200),
		e("vmnewer", 10, 100),
		e("onlyhost", 5, 50),     // new on the host
		e("vmdeleted", 7, 70),    // in the base, unchanged on the host: the VM deleted it
		e("vmdelchanged", 8, 81), // the VM deleted it, but the host changed it: it goes back
		e("tie", 12, 100),        // same time, longer on the host
	}
	vm := []Entry{
		e("same", 10, 100),
		e("hostnewer", 10, 100),
		e("vmnewer", 30, 300),
		e("onlyvm", 3, 30),         // new in the VM
		e("hostdeleted", 4, 40),    // in the base, unchanged in the VM: the host deleted it
		e("hostdelchanged", 6, 61), // the host deleted it, but the VM changed it
		e("tie", 11, 100),
	}
	base := []Entry{e("same", 10, 100), e("vmdeleted", 7, 70), e("vmdelchanged", 8, 80), e("hostdeleted", 4, 40), e("hostdelchanged", 6, 60)}
	p := Reconcile(host, vm, base, false)
	check := func(what string, got []string, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(names(got), append([]string{}, want...)) {
			t.Errorf("%s = %v, want %v", what, names(got), want)
		}
	}
	check("Push", p.Push, "hostnewer", "onlyhost", "tie", "vmdelchanged")
	check("Pull", p.Pull, "hostdelchanged", "onlyvm", "vmnewer")
	check("DeleteVM", p.DeleteVM, "hostdeleted")
	check("DeleteHost", p.DeleteHost, "vmdeleted")
	var bn []string
	for _, b := range p.Base {
		bn = append(bn, filepath.Base(b.Path))
	}
	check("Base", bn, "hostdelchanged", "hostnewer", "onlyhost", "onlyvm", "same", "tie", "vmdelchanged", "vmnewer")

	// a host copy that did not exist deletes nothing in the VM
	p = Reconcile(nil, vm, base, true)
	if len(p.DeleteVM) != 0 || len(p.Pull) != len(vm) {
		t.Errorf("fresh host: %+v", p)
	}
}

func TestReconcileMassDelete(t *testing.T) {
	var vm, base []Entry
	for i := range 30 {
		x := e(string(rune('a'+i%26))+string(rune('a'+i/26)), 1, 1)
		vm, base = append(vm, x), append(base, x)
	}
	// an emptied host copy (it exists, but holds nothing): the files come back, none is deleted
	p := Reconcile(nil, vm, base, false)
	if len(p.DeleteVM) != 0 || len(p.Pull) != 30 || p.Guarded != 30 {
		t.Errorf("mass delete not guarded: %d deletes, %d pulls, %d guarded", len(p.DeleteVM), len(p.Pull), p.Guarded)
	}
	// a few deletions pass
	p = Reconcile(vm[3:], vm, base, false)
	if len(p.DeleteVM) != 3 || p.Guarded != 0 {
		t.Errorf("small delete: %+v", p.DeleteVM)
	}
}

func TestRoundTrip(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	put := func(dir, p, body string, mt time.Time) {
		f := filepath.Join(dir, filepath.FromSlash("claude/tier2/"+k+"/"+p))
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, []byte(body), 0o600)
		os.Chtimes(f, mt, mt)
	}
	t0 := time.Date(2026, 11, 30, 12, 0, 0, 123456000, time.UTC)
	put(src, "projects/-workspace/a.jsonl", "aaa", t0)
	put(src, "projects/-workspace/b/sub.jsonl", "bb", t0)
	put(dst, "projects/-workspace/old.jsonl", "o", t0)
	put(dst, "keep.md", "newer in dst", t0.Add(time.Hour))
	put(src, "keep.md", "older", t0)
	if runtime.GOOS != "windows" {
		os.Symlink("/etc/passwd", filepath.Join(src, "claude/tier2/"+k+"/link"))
		mkfifo(filepath.Join(src, "claude/tier2/"+k+"/fifo"))
	}
	sr, _ := os.OpenRoot(src)
	dr, _ := os.OpenRoot(dst)
	defer sr.Close()
	defer dr.Close()
	es, err := Scan(sr)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, x := range es {
		paths = append(paths, x.Path)
	}
	if len(paths) != 3 {
		t.Fatalf("scan: %v", paths)
	}
	var buf bytes.Buffer
	// the planted link and FIFO are refused by name too, as a hostile list would name them
	if err := WriteTar(&buf, sr, append(paths, "claude/tier2/"+k+"/link", "claude/tier2/"+k+"/fifo"),
		[]string{"claude/tier2/" + k + "/projects/-workspace/old.jsonl"}); err != nil {
		t.Fatal(err)
	}
	res, err := Sink{Root: dr, UID: -1}.Apply(&buf, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Written != 2 || res.Deleted != 1 || res.Kept != 1 {
		t.Errorf("result %+v", res)
	}
	b, _ := os.ReadFile(filepath.Join(dst, "claude/tier2/"+k+"/projects/-workspace/b/sub.jsonl"))
	if string(b) != "bb" {
		t.Errorf("content %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "claude/tier2/"+k+"/keep.md")); string(b) != "newer in dst" {
		t.Errorf("a newer file was replaced: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(dst, "claude/tier2/"+k+"/link")); err == nil {
		t.Error("a link was sent")
	}
	// times travel, so both sides then agree
	de, _ := Scan(dr)
	got := map[string]Entry{}
	for _, x := range de {
		got[x.Path] = x
	}
	for _, x := range es {
		if x.Path == "claude/tier2/"+k+"/keep.md" {
			continue
		}
		if got[x.Path] != x {
			t.Errorf("%s: %+v, want %+v", x.Path, got[x.Path], x)
		}
	}
	if p := Reconcile(es, de, nil, false); len(p.Push)+len(p.Pull) != 1 {
		t.Errorf("after the copy: %+v", p)
	}
}

func TestApplyRefuses(t *testing.T) {
	dst := t.TempDir()
	dr, _ := os.OpenRoot(dst)
	defer dr.Close()
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "x"), 0o700)
	os.WriteFile(filepath.Join(src, "x", "y"), []byte("z"), 0o600)
	sr, _ := os.OpenRoot(src)
	defer sr.Close()
	var buf bytes.Buffer
	if err := WriteTar(&buf, sr, []string{"x/y"}, nil); err == nil {
		t.Error("WriteTar sent an invalid path")
	}
	// a deletion list where one is not allowed is an invalid entry
	buf.Reset()
	WriteTar(&buf, sr, nil, []string{"claude/tier2/" + k + "/a"})
	if _, err := (Sink{Root: dr, UID: -1}).Apply(&buf, false); err == nil {
		t.Error("deletions applied where none are allowed")
	}
}

func TestNormalizeRemote(t *testing.T) {
	for in, want := range map[string]string{
		"git@github.com:SamaritanArk/agent-sandboxes.git":           "github.com/SamaritanArk/agent-sandboxes",
		"https://github.com/SamaritanArk/agent-sandboxes":           "github.com/SamaritanArk/agent-sandboxes",
		"https://user:tok@GitHub.com/SamaritanArk/agent-sandboxes/": "github.com/SamaritanArk/agent-sandboxes",
		"ssh://git@git.example.org:2222/a/b.git":                    "git.example.org:2222/a/b",
		"/srv/git/repo.git":                                         "",
		"file:///srv/git/repo.git":                                  "",
		"../other":                                                  "",
		"":                                                          "",
	} {
		if got := NormalizeRemote(in); got != want {
			t.Errorf("NormalizeRemote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKey(t *testing.T) {
	a, b := ID(HomeIdentity("code/a")), ID(HomeIdentity("code/b"))
	if len(a) != 16 || !ValidKey(a) || Key([]string{a}) != a {
		t.Errorf("single key %q", a)
	}
	if Key([]string{a, b}) != Key([]string{b, a}) || len(Key([]string{a, b})) != 32 {
		t.Error("set key depends on order")
	}
	if Key(nil) != "" {
		t.Error("empty set has a key")
	}
}

func TestRekey(t *testing.T) {
	const nk = "fedcba9876543210"
	dir := t.TempDir()
	w := func(p, body string) {
		f := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(f), 0o700)
		os.WriteFile(f, []byte(body), 0o600)
	}
	w("claude/tier2/"+k+"/projects/-workspace/a.jsonl", "old")
	w("claude/tier2/"+k+"/projects/-workspace/both.jsonl", "old copy")
	w("claude/tier2/"+nk+"/projects/-workspace/both.jsonl", "new copy")
	w("codex/tier3/"+k+"/s.jsonl", "codex")
	w("claude/tier2/aaaaaaaaaaaaaaaa/other.jsonl", "untouched")
	r, _ := os.OpenRoot(dir)
	defer r.Close()
	if err := Rekey(r, k, nk, -1); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"claude/tier2/" + nk + "/projects/-workspace/a.jsonl":    "old",
		"claude/tier2/" + nk + "/projects/-workspace/both.jsonl": "new copy",
		"codex/tier3/" + nk + "/s.jsonl":                         "codex",
		"claude/tier2/aaaaaaaaaaaaaaaa/other.jsonl":              "untouched",
	} {
		if b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p))); string(b) != want {
			t.Errorf("%s: %q, want %q", p, b, want)
		}
	}
	for _, gone := range []string{"claude/tier2/" + k, "codex/tier3/" + k} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(gone))); err == nil {
			t.Errorf("%s left", gone)
		}
	}
	for _, bad := range [][2]string{{k, k}, {"x", nk}, {k, "../" + nk}} {
		if err := Rekey(r, bad[0], bad[1], -1); err == nil {
			t.Errorf("rekey %q accepted", bad)
		}
	}
}

// TestParentLink: a link in place of a directory never leads an exchange into another tier's
// history, to read, write, or delete there, also when it takes the directory's place in between.
func TestParentLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a privilege there")
	}
	dir := t.TempDir()
	t2, t3 := "claude/tier2/"+k, "claude/tier3/"+k
	at := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	os.MkdirAll(at(t3+"/g/memory"), 0o755)
	os.MkdirAll(at(t2), 0o755)
	secret := at(t3 + "/g/memory/M.md")
	os.WriteFile(secret, []byte("tier 3"), 0o600)
	os.Chtimes(secret, time.Unix(1, 0), time.Unix(1, 0))
	os.Symlink("../../tier3/"+k+"/g", at(t2+"/g"))
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p := t2 + "/g/memory/M.md"
	var buf bytes.Buffer
	if err := WriteTar(&buf, root, []string{p}, nil); err != nil || bytes.Contains(buf.Bytes(), []byte("tier 3")) {
		t.Errorf("read through the link: %v", err)
	}
	sink := Sink{Root: root, UID: -1}
	if ok, err := sink.Delete(p); ok || err != nil {
		t.Errorf("deleted through the link: %v %v", ok, err)
	}
	if _, err := sink.receive(p, 3, time.Unix(9, 0), bytes.NewReader([]byte("new"))); err == nil {
		t.Error("written through the link")
	}
	if b, _ := os.ReadFile(secret); string(b) != "tier 3" {
		t.Errorf("the other tier's file is %q", b)
	}
	// swapped after the check: what was opened is not what was looked at
	parent, _ := root.OpenRoot(t2)
	defer parent.Close()
	os.Remove(at(t2 + "/g"))
	os.Mkdir(at(t2+"/g"), 0o755)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			os.Rename(at(t2+"/g"), at(t2+"/h"))
			os.Symlink("../../tier3/"+k+"/g", at(t2+"/g"))
			os.Remove(at(t2 + "/g"))
			os.Rename(at(t2+"/h"), at(t2+"/g"))
		}
	}()
	want, _ := os.Stat(at(t3 + "/g"))
	for i := 0; i < 3000; i++ {
		if r, err := openChild(parent, "g", false, false, -1); err == nil {
			if st, err := r.Stat("."); err == nil && os.SameFile(st, want) {
				t.Error("the other tier's directory was opened")
			}
			r.Close()
		}
	}
	close(stop)
	<-done
}
