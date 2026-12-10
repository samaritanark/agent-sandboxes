//go:build linux

package runtime

// What a microVM leaves behind when its shim dies or stops serving (S8, the wedged Kata shim of
// 2026-11-29): containerd cannot delete a task whose shim does not answer, so the container stays
// listed; the shim's Cloud Hypervisor and virtiofsd lived on; and Kata's run directories stayed.
// Destroy falls back to this sweep when the shim does not answer: it kills the microVM's own
// processes, found by their command lines, and removes Kata's directories for it once nothing is
// mounted below them. Nothing here is matched by a prefix of the ID, only by the whole ID.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// KataRunDirs are Kata's per-sandbox run directories; each is joined with the container ID (a
// session's microVM is its own Kata sandbox, so the two IDs are the same).
var KataRunDirs = []string{"/run/vc/vm", "/run/vc/sbs"}

// Leftover is one process the sweep found for a microVM.
type Leftover struct {
	PID    int
	Name   string // the program's base name
	Zombie bool   // it has exited and waits for its parent to reap it
	PPID   int
}

// safeID is whether id can name a file and match an argument without matching another ID.
func safeID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\x00")
}

// belongs is whether a process's arguments are id's microVM's: a containerd shim started for id
// (-id <id>), runsc given id as an argument, or anything naming a path in Kata's run directories
// for id (Cloud Hypervisor's API socket, virtiofsd's socket).
func belongs(argv []string, id string) bool {
	if len(argv) == 0 {
		return false
	}
	base := filepath.Base(argv[0])
	for i, a := range argv {
		if strings.HasPrefix(base, "containerd-shim-") && a == "-id" && i+1 < len(argv) && argv[i+1] == id {
			return true
		}
		if base == "runsc" && i > 0 && a == id {
			return true
		}
		for _, d := range KataRunDirs {
			p := d + "/" + id
			// the path may follow a flag's '=' (--socket-path=/run/vc/vm/<id>/vhost-fs.sock)
			if j := strings.Index(a, p); j >= 0 && (j == 0 || a[j-1] == '=') {
				rest := a[j+len(p):]
				if rest == "" || rest[0] == '/' {
					return true
				}
			}
		}
	}
	return false
}

// FindLeftovers lists the processes under procRoot (/proc) that belong to id's microVM.
func FindLeftovers(procRoot, id string) ([]Leftover, error) {
	if !safeID(id) {
		return nil, fmt.Errorf("unsafe container ID %q", id)
	}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var out []Leftover
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		dir := filepath.Join(procRoot, e.Name())
		b, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue // gone already
		}
		argv := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if !belongs(argv, id) {
			continue
		}
		l := Leftover{PID: pid, Name: filepath.Base(argv[0])}
		if st, err := os.ReadFile(filepath.Join(dir, "stat")); err == nil {
			// pid (comm) state ppid ...: comm may hold spaces and parentheses, so read after the last ')'
			if i := bytes.LastIndexByte(st, ')'); i >= 0 {
				if f := strings.Fields(string(st[i+1:])); len(f) >= 2 {
					l.Zombie = f[0] == "Z"
					l.PPID, _ = strconv.Atoi(f[1])
				}
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// mountedUnder is whether mountinfo (/proc/self/mountinfo) lists a mount at dir or below it.
// Kata bind-mounts a session's workspace below its run directories; removing one with a mount
// still in it would delete the operator's files.
func mountedUnder(mountinfo, dir string) (bool, error) {
	f, err := os.Open(mountinfo)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 {
			continue
		}
		mp := unescapeMount(fs[4])
		if mp == dir || strings.HasPrefix(mp, dir+"/") {
			return true, nil
		}
	}
	return false, sc.Err()
}

// unescapeMount undoes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Sweep is the leftover cleanup for id's microVM: it SIGKILLs every process of the microVM's
// that has not exited, waits up to wait for them to go, and removes Kata's run directories for
// id that have nothing mounted below them. It returns what it could not clean up, one line each
// (zombies are named with their parent: only the parent's exit or wait clears them).
func Sweep(procRoot, mountinfo, id string, wait time.Duration) (left []string, err error) {
	ls, err := FindLeftovers(procRoot, id)
	if err != nil {
		return nil, err
	}
	for _, l := range ls {
		if !l.Zombie {
			syscall.Kill(l.PID, syscall.SIGKILL)
		}
	}
	deadline := time.Now().Add(wait)
	for {
		if ls, err = FindLeftovers(procRoot, id); err != nil {
			return nil, err
		}
		alive := 0
		for _, l := range ls {
			if !l.Zombie {
				alive++
			}
		}
		if alive == 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, l := range ls {
		if l.Zombie {
			left = append(left, fmt.Sprintf("%s (pid %d) exited but was not reaped by its parent (pid %d)", l.Name, l.PID, l.PPID))
		} else {
			left = append(left, fmt.Sprintf("%s (pid %d) did not exit after SIGKILL", l.Name, l.PID))
		}
	}
	for _, d := range KataRunDirs {
		dir := d + "/" + id
		if _, err := os.Lstat(dir); err != nil {
			continue
		}
		busy, err := mountedUnder(mountinfo, dir)
		switch {
		case err != nil:
			left = append(left, fmt.Sprintf("%s kept: cannot read the mount table: %v", dir, err))
		case busy:
			left = append(left, fmt.Sprintf("%s kept: something is still mounted below it", dir))
		default:
			if err := os.RemoveAll(dir); err != nil {
				left = append(left, fmt.Sprintf("%s: %v", dir, err))
			}
		}
	}
	return left, nil
}
