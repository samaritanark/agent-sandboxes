//go:build linux

package runtime

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeProc writes a /proc with the given processes: pid -> (state, ppid, argv).
type fakeProcEntry struct {
	state string
	ppid  int
	argv  []string
}

func writeProc(t *testing.T, ps map[int]fakeProcEntry) string {
	root := t.TempDir()
	for pid, p := range ps {
		d := filepath.Join(root, strconv.Itoa(pid))
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(p.argv, "\x00")+"\x00"), 0o644)
		comm := filepath.Base(p.argv[0])
		os.WriteFile(filepath.Join(d, "stat"), []byte(strconv.Itoa(pid)+" (a (b) "+comm+") "+p.state+" "+strconv.Itoa(p.ppid)+" 1 1 0\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(root, "self"), 0o755) // not a pid
	return root
}

// pids far above pid_max: the sweep's SIGKILLs reach no real process
const p0 = 1 << 30

func TestFindLeftovers(t *testing.T) {
	id := "ses-20261129-010934-8993"
	proc := writeProc(t, map[int]fakeProcEntry{
		p0 + 1: {"S", 1, []string{"/usr/local/bin/containerd-shim-kata-v2", "-namespace", "sandbox", "-address", "/run/containerd/containerd.sock", "-id", id}},
		p0 + 2: {"Z", p0 + 1, []string{"/opt/kata/bin/cloud-hypervisor", "--api-socket", "/run/vc/vm/" + id + "/clh-api.sock"}},
		p0 + 3: {"S", p0 + 1, []string{"/opt/kata/libexec/virtiofsd", "--socket-path=/run/vc/vm/" + id + "/vhost-fs.sock", "--shared-dir=/run/kata-containers/shared/sandboxes/" + id + "/shared"}},
		p0 + 4: {"S", 1, []string{"/usr/bin/runsc", "--root", "/run/containerd/runsc/sandbox", "boot", id}},
		// not this microVM's: a dependency of the same session, a longer ID, another session
		p0 + 5: {"S", 1, []string{"/usr/local/bin/containerd-shim-kata-v2", "-id", "postgres." + id}},
		p0 + 6: {"S", 1, []string{"/opt/kata/bin/cloud-hypervisor", "--api-socket", "/run/vc/vm/" + id + "x/clh-api.sock"}},
		p0 + 7: {"S", 1, []string{"/opt/kata/bin/cloud-hypervisor", "--api-socket", "/run/vc/vm/postgres." + id + "/clh-api.sock"}},
		p0 + 8: {"S", 1, []string{"/usr/bin/vim", id}},
		p0 + 9: {"S", 1, []string{"/usr/bin/grep", "x/run/vc/vm/" + id + "/"}},
		p0 + 0: {"S", 1, []string{"/usr/bin/runsc", "--root", "/run/containerd/runsc/sandbox", "boot", "postgres." + id}},
	})
	ls, err := FindLeftovers(proc, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range ls {
		got = append(got, strconv.Itoa(l.PID-p0)+":"+l.Name+":"+strconv.FormatBool(l.Zombie))
	}
	sort.Strings(got)
	want := []string{"1:containerd-shim-kata-v2:false", "2:cloud-hypervisor:true", "3:virtiofsd:false", "4:runsc:false"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", ".", "..", "a/b"} {
		if _, err := FindLeftovers(proc, bad); err == nil {
			t.Errorf("ID %q accepted", bad)
		}
	}
}

// TestSweepDirs: Kata's run directories go unless something is still mounted below them (a
// session's workspace, which removing would delete).
func TestSweepDirs(t *testing.T) {
	base := t.TempDir()
	vm, sbs := filepath.Join(base, "vm"), filepath.Join(base, "s bs") // mountinfo escapes the space
	old := KataRunDirs
	KataRunDirs = []string{vm, sbs}
	defer func() { KataRunDirs = old }()
	id := "ses-1"
	for _, d := range KataRunDirs {
		os.MkdirAll(filepath.Join(d, id, "shared"), 0o755)
		os.WriteFile(filepath.Join(d, id, "shared", "file"), []byte("x"), 0o644)
	}
	os.MkdirAll(filepath.Join(vm, id+"x"), 0o755) // another ID's
	mi := filepath.Join(base, "mountinfo")
	os.WriteFile(mi, []byte(
		"36 35 98:0 / / rw - ext4 /dev/root rw\n"+
			"40 36 0:5 /code/my\\040repo "+strings.ReplaceAll(sbs, " ", "\\040")+"/"+id+"/shared rw - virtiofs x rw\n"), 0o644)
	proc := writeProc(t, map[int]fakeProcEntry{
		p0 + 1: {"Z", 1, []string{"/opt/kata/bin/cloud-hypervisor", "--api-socket", vm + "/" + id + "/clh-api.sock"}},
		p0 + 2: {"S", 1, []string{"/opt/kata/libexec/virtiofsd", "--socket-path=" + vm + "/" + id + "/vhost-fs.sock"}},
	})
	start := time.Now()
	left, err := Sweep(proc, mi, id, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the sweep did not give up waiting")
	}
	if _, err := os.Stat(filepath.Join(vm, id)); !os.IsNotExist(err) {
		t.Errorf("%s/%s kept with nothing mounted below it", vm, id)
	}
	if _, err := os.Stat(filepath.Join(sbs, id, "shared", "file")); err != nil {
		t.Errorf("the mounted directory's contents were removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vm, id+"x")); err != nil {
		t.Errorf("another ID's directory was removed: %v", err)
	}
	all := strings.Join(left, "\n")
	for _, w := range []string{"cloud-hypervisor (pid " + strconv.Itoa(p0+1) + ") exited but was not reaped", "virtiofsd (pid " + strconv.Itoa(p0+2) + ") did not exit", sbs + "/" + id + " kept: something is still mounted"} {
		if !strings.Contains(all, w) {
			t.Errorf("report lacks %q:\n%s", w, all)
		}
	}
}
