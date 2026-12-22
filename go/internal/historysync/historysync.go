// Package historysync keeps the agents' conversation history in step between the sandbox VM's
// store (sessionspec.AgentHistoryStore) and the host's copy (~/.sandbox/agent-history), so that a
// conversation can be resumed on any machine that syncs ~/.sandbox (Syncthing, say), and outlives
// a rebuilt VM (owner decision 2026-11-30: on by default, as v2's history in ~/.sandbox was).
//
// Both stores have the same layout: <agent>/tier<2|3>/<key>/<the agent's own files>. Each side
// lists its files (path, size, modification time); the VM also keeps the list both sides agreed on
// at the last exchange (the base). Reconcile compares the three: a file changed on one side goes to
// the other (the later modification time wins when both changed), and a file one side deleted
// since the base is deleted on the other, unless the other side changed it. Only regular files
// travel, each under a checked path, never followed through a link; the history is the agent's
// output, so it is data here, never configuration.
package historysync

import (
	"archive/tar"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Limits on one exchange.
const (
	MaxFiles = 200_000 // files in one store
	MaxFile  = 256 << 20
	MaxTotal = 4 << 30 // bytes in one transfer
	MaxPath  = 512
	MaxDepth = 16
)

// DeleteList is the tar entry, first in a transfer, that lists the paths to delete (a JSON array).
// Its name is not a valid history path, so it cannot be mistaken for one.
const DeleteList = ".delete"

// tmpPrefix starts the name of a file being received; such files are never listed or sent.
const tmpPrefix = ".hs-tmp-"

// Entry is one file in a store: its slash path, size, and modification time in microseconds.
type Entry struct {
	Path  string `json:"p"`
	Size  int64  `json:"s"`
	MTime int64  `json:"m"`
}

// State is what the VM reports: its files, and the base of the last exchange.
type State struct {
	Files []Entry `json:"files"`
	Base  []Entry `json:"base"`
}

var (
	agentRE = regexp.MustCompile(`^[a-z]{1,16}$`)
	tierRE  = regexp.MustCompile(`^tier[23]$`)
	keyRE   = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
)

// ValidPath is whether p is a file path in a store: <agent>/tier<2|3>/<key>/ and at least one
// name below, each a plain name every host can hold (no Windows-reserved characters), and not a
// file a sync tool or a receive is still writing.
func ValidPath(p string) bool {
	if p == "" || len(p) > MaxPath {
		return false
	}
	parts := strings.Split(p, "/")
	if len(parts) < 4 || len(parts) > MaxDepth || !validPrefix(parts) {
		return false
	}
	for _, c := range parts[3:] {
		if !validName(c) {
			return false
		}
	}
	return true
}

// validPrefix checks the agent, tier, and key components present in parts.
func validPrefix(parts []string) bool {
	checks := []*regexp.Regexp{agentRE, tierRE, keyRE}
	for i, c := range parts {
		if i >= len(checks) {
			break
		}
		if !checks[i].MatchString(c) {
			return false
		}
	}
	return true
}

func validName(c string) bool {
	if c == "" || c == "." || c == ".." || len(c) > 255 || strings.HasSuffix(c, " ") || strings.HasSuffix(c, ".") ||
		strings.ContainsAny(c, `\:*?"<>|`) || strings.HasPrefix(c, tmpPrefix) ||
		strings.Contains(c, ".sync-conflict-") || strings.HasPrefix(c, ".syncthing.") || strings.HasPrefix(c, "~syncthing~") {
		return false
	}
	for _, r := range c {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Scan lists the regular files under root with a valid path, in path order. Links and other
// non-regular files are skipped, never followed.
func Scan(root *os.Root) ([]Entry, error) {
	var out []Entry
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			return nil // a directory that vanished or cannot be read: skipped
		}
		if p == "." {
			return nil
		}
		parts := strings.Split(p, "/")
		if d.IsDir() {
			if len(parts) >= MaxDepth || !validPrefix(parts) || (len(parts) > 3 && !validName(parts[len(parts)-1])) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !ValidPath(p) {
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		if len(out) >= MaxFiles {
			return fmt.Errorf("more than %d files", MaxFiles)
		}
		out = append(out, Entry{Path: p, Size: fi.Size(), MTime: fi.ModTime().UnixMicro()})
		return nil
	})
	return out, err
}

// CheckEntries refuses a list with an invalid or repeated path, or too many entries.
func CheckEntries(es []Entry) error {
	if len(es) > MaxFiles {
		return fmt.Errorf("more than %d files", MaxFiles)
	}
	seen := make(map[string]bool, len(es))
	for _, e := range es {
		if !ValidPath(e.Path) || e.Size < 0 {
			return fmt.Errorf("%q is not a history file", e.Path)
		}
		if seen[e.Path] {
			return fmt.Errorf("%s listed twice", e.Path)
		}
		seen[e.Path] = true
	}
	return nil
}

// Plan is what one exchange does.
type Plan struct {
	Push       []string // host to VM
	Pull       []string // VM to host
	DeleteVM   []string
	DeleteHost []string
	Base       []Entry // the files both sides hold once the plan is carried out
	Guarded    int     // deletions not made because they were too many (see Reconcile)
}

// Empty is whether the plan moves nothing.
func (p Plan) Empty() bool {
	return len(p.Push)+len(p.Pull)+len(p.DeleteVM)+len(p.DeleteHost) == 0
}

// massDelete: a side that lost more than this many files, and more than half of the base, since
// the last exchange is more likely an emptied or unsynced directory than the agent's own cleanup;
// those deletions are not passed on, and the files come back instead.
const massDelete = 20

// Reconcile plans an exchange from the host's files, the VM's, and the base. hostFresh says the
// host's copy did not exist before this exchange: nothing missing from it counts as deleted.
func Reconcile(host, vm, base []Entry, hostFresh bool) Plan {
	p := reconcile(host, vm, base, hostFresh)
	n := len(base)
	if (len(p.DeleteVM) > massDelete && 2*len(p.DeleteVM) > n) || (len(p.DeleteHost) > massDelete && 2*len(p.DeleteHost) > n) {
		guarded := len(p.DeleteVM) + len(p.DeleteHost)
		p = reconcile(host, vm, nil, true)
		p.Guarded = guarded
	}
	return p
}

func reconcile(host, vm, base []Entry, hostFresh bool) Plan {
	h, v, b := index(host), index(vm), index(base)
	paths := make([]string, 0, len(h)+len(v))
	for k := range h {
		paths = append(paths, k)
	}
	for k := range v {
		if _, ok := h[k]; !ok {
			paths = append(paths, k)
		}
	}
	sort.Strings(paths)
	var p Plan
	for _, k := range paths {
		he, hok := h[k]
		ve, vok := v[k]
		be, bok := b[k]
		switch {
		case hok && vok:
			switch {
			case same(he, ve):
				p.Base = append(p.Base, he)
			case newer(he, ve):
				p.Push = append(p.Push, k)
				p.Base = append(p.Base, he)
			default:
				p.Pull = append(p.Pull, k)
				p.Base = append(p.Base, ve)
			}
		case hok:
			if bok && same(he, be) {
				p.DeleteHost = append(p.DeleteHost, k) // the VM deleted it, and the host did not change it
			} else {
				p.Push = append(p.Push, k)
				p.Base = append(p.Base, he)
			}
		default:
			if bok && same(ve, be) && !hostFresh {
				p.DeleteVM = append(p.DeleteVM, k)
			} else {
				p.Pull = append(p.Pull, k)
				p.Base = append(p.Base, ve)
			}
		}
	}
	return p
}

func index(es []Entry) map[string]Entry {
	m := make(map[string]Entry, len(es))
	for _, e := range es {
		m[e.Path] = e
	}
	return m
}

func same(a, b Entry) bool { return a.Size == b.Size && a.MTime == b.MTime }

// newer is whether a should replace b: modified later, or at the same time but longer (the
// transcripts only grow).
func newer(a, b Entry) bool { return a.MTime > b.MTime || (a.MTime == b.MTime && a.Size > b.Size) }

// WriteTar writes the files paths of root as a tar, after the deletion list when there is one.
// Each file is opened without following a link and must still be a regular file; its size and
// time are taken as it is now.
func WriteTar(w io.Writer, root *os.Root, paths, deletes []string) error {
	tw := tar.NewWriter(w)
	if len(deletes) > 0 {
		b, _ := json.Marshal(deletes)
		if err := tw.WriteHeader(&tar.Header{Name: DeleteList, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(b)), Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
	}
	var total int64
	for _, p := range paths {
		if !ValidPath(p) {
			return fmt.Errorf("%q is not a history file", p)
		}
		n, err := writeOne(tw, root, p, MaxTotal-total)
		if err != nil {
			return err
		}
		total += n
	}
	return tw.Close()
}

// writeOne adds one file; a file gone since it was listed is skipped.
func writeOne(tw *tar.Writer, root *os.Root, p string, room int64) (int64, error) {
	root, err := openDir(root, path.Dir(p), false, -1)
	if err != nil {
		return 0, nil // its directory is gone, or is a link now
	}
	defer root.Close()
	name := path.Base(p)
	if st, err := root.Lstat(name); err != nil || !st.Mode().IsRegular() {
		return 0, nil // gone since it was listed, or not a file (a link, a FIFO): never sent
	}
	f, err := root.OpenFile(name, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		if st, lerr := root.Lstat(name); lerr != nil || !st.Mode().IsRegular() {
			return 0, nil // replaced by a link or the like since the check above
		}
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, nil
	}
	if fi.Size() > MaxFile || fi.Size() > room {
		return 0, fmt.Errorf("%s: too large", p)
	}
	h := &tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o600, Size: fi.Size(),
		ModTime: time.UnixMicro(fi.ModTime().UnixMicro()), Format: tar.FormatPAX}
	if err := tw.WriteHeader(h); err != nil {
		return 0, err
	}
	if _, err := io.CopyN(tw, f, fi.Size()); err != nil {
		return 0, fmt.Errorf("%s: %w", p, err) // it shrank while read; the next exchange sends it
	}
	return fi.Size(), nil
}

// Sink is a store that receives a transfer.
type Sink struct {
	Root *os.Root
	// UID owns the key directories and everything received below them (-1: left as made).
	UID int
}

// Result counts what a transfer did.
type Result struct{ Written, Deleted, Kept int }

// Apply reads a transfer from r: the deletion list first (when allowed), then each file, written
// beside its place and renamed over it. A file the store holds with a later time than the one
// received is kept: it changed during the exchange, and the next one sends it back.
func (s Sink) Apply(r io.Reader, allowDeletes bool) (Result, error) {
	var res Result
	tr := tar.NewReader(r)
	var total int64
	first := true
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		if h.Name == DeleteList && first && allowDeletes {
			first = false
			if h.Size > 64<<20 {
				return res, errors.New("deletion list too large")
			}
			var dels []string
			if err := json.NewDecoder(io.LimitReader(tr, h.Size)).Decode(&dels); err != nil {
				return res, fmt.Errorf("deletion list: %w", err)
			}
			for _, d := range dels {
				ok, err := s.Delete(d)
				if err != nil {
					return res, err
				}
				if ok {
					res.Deleted++
				}
			}
			continue
		}
		first = false
		if h.Typeflag != tar.TypeReg || !ValidPath(h.Name) {
			return res, fmt.Errorf("refused entry %q", h.Name)
		}
		if h.Size < 0 || h.Size > MaxFile || total+h.Size > MaxTotal {
			return res, fmt.Errorf("%s: too large", h.Name)
		}
		total += h.Size
		wrote, err := s.receive(h.Name, h.Size, h.ModTime, tr)
		if err != nil {
			return res, err
		}
		if wrote {
			res.Written++
		} else {
			res.Kept++
		}
	}
}

// Delete removes the regular file p, if it is one; it says whether it did.
func (s Sink) Delete(p string) (bool, error) {
	if !ValidPath(p) {
		return false, fmt.Errorf("%q is not a history file", p)
	}
	root, err := openDir(s.Root, path.Dir(p), false, -1)
	if err != nil {
		return false, nil // a parent that is not a directory: nothing to delete
	}
	defer root.Close()
	if st, err := root.Lstat(path.Base(p)); err != nil || !st.Mode().IsRegular() {
		return false, nil
	}
	return true, root.Remove(path.Base(p))
}

func (s Sink) receive(p string, size int64, mt time.Time, r io.Reader) (bool, error) {
	root, err := openDir(s.Root, path.Dir(p), true, s.UID)
	if err != nil {
		return false, err
	}
	defer root.Close()
	name := path.Base(p)
	if st, err := root.Lstat(name); err == nil {
		if !st.Mode().IsRegular() {
			return false, fmt.Errorf("%s is not a regular file", p)
		}
		if st.ModTime().UnixMicro() > mt.UnixMicro() {
			_, err := io.CopyN(io.Discard, r, size)
			return false, err
		}
	}
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp := tmpPrefix + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	_, err = io.CopyN(f, r, size)
	if err == nil && s.UID >= 0 {
		err = f.Chown(s.UID, -1)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Chtimes(tmp, mt, mt)
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		root.Remove(tmp)
		return false, err
	}
	return true, nil
}

// errNotDir is a parent of a path that is no directory of the store's: a link, a file, or nothing.
var errNotDir = errors.New("not a directory")

// openDir opens dir, a directory below root, one component at a time and never through a link: an
// os.Root keeps a link from leading out of the store, but not from one tier's history to another's,
// and the agent can put one in place of a directory at any time. With make, what is missing is
// made, the key directory and those below it owned by uid (-1: left as made).
func openDir(root *os.Root, dir string, make bool, uid int) (*os.Root, error) {
	cur := root
	for i, name := range strings.Split(dir, "/") {
		next, err := openChild(cur, name, make, i >= 2, uid)
		if cur != root {
			cur.Close()
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		cur = next
	}
	return cur, nil
}

func openChild(cur *os.Root, name string, make, own bool, uid int) (*os.Root, error) {
	if make {
		err := cur.Mkdir(name, 0o700)
		if err == nil && own && uid >= 0 {
			err = cur.Lchown(name, uid, -1)
		}
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	st, err := cur.Lstat(name)
	if err != nil || !st.IsDir() {
		return nil, errNotDir
	}
	next, err := cur.OpenRoot(name)
	if err != nil {
		return nil, errNotDir // replaced since
	}
	if got, err := next.Stat("."); err != nil || !os.SameFile(st, got) {
		next.Close()
		return nil, errNotDir // a link took its place in between
	}
	return next, nil
}

// Key is a launch's history key from its repositories' history IDs: the one ID, or a hash of the
// sorted IDs (as the VM's repository-set key, design 5.7 item 2).
func Key(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	if len(ids) == 1 {
		return ids[0]
	}
	s := append([]string(nil), ids...)
	sort.Strings(s)
	return hashHex(strings.Join(s, "\n"), 16)
}

// ValidKey is whether k has a history key's form.
func ValidKey(k string) bool { return keyRE.MatchString(k) }

// Rekey moves, for every agent and tier in the store at root, what is kept under key old into key
// key: each file the new key does not already have (a copy there, from another machine say,
// stays), then the old key's directory is removed. Directories made below the new key are owned
// by uid (-1: left as made). It is how history kept under a repository set's old key (the VM's own
// repository IDs) joins the key that is the same on every machine; host and VM both do it, so the
// move is never mistaken for a deletion.
func Rekey(root *os.Root, old, key string, uid int) error {
	if !keyRE.MatchString(old) || !keyRE.MatchString(key) || old == key {
		return fmt.Errorf("bad rekey %q to %q", old, key)
	}
	agents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, ag := range agents {
		if !ag.IsDir() || !agentRE.MatchString(ag.Name()) {
			continue
		}
		for _, tier := range []string{"tier2", "tier3"} {
			if err := rekeyOne(root, ag.Name()+"/"+tier, old, key, uid); err != nil {
				return err
			}
		}
	}
	return nil
}

func rekeyOne(root *os.Root, tierDir, old, key string, uid int) error {
	from, to := tierDir+"/"+old, tierDir+"/"+key
	st, err := root.Lstat(from)
	if err != nil {
		return nil // nothing kept under the old key here
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", from)
	}
	s := Sink{Root: root, UID: uid}
	err = fs.WalkDir(root.FS(), from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := to + p[len(from):]
		if d.IsDir() {
			r, err := openDir(root, dst, true, uid)
			if err == nil {
				r.Close()
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if _, err := root.Lstat(dst); err == nil {
			return nil // the new key already has it: that one stays
		}
		// copied, not renamed: a rename would take its path through whatever is there by then
		dir, err := openDir(root, path.Dir(p), false, -1)
		if err != nil {
			return err
		}
		defer dir.Close()
		f, err := dir.OpenFile(path.Base(p), os.O_RDONLY|oNoFollow, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return err
		}
		_, err = s.receive(dst, fi.Size(), fi.ModTime(), f)
		return err
	})
	if err != nil {
		return err
	}
	return root.RemoveAll(from)
}
