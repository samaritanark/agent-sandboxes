package vetting

// What an attestation covers is read here. The gates run on the VM's copy of a repository, whose
// .git an earlier session's agent could write: any ref, a replace ref, a graft, or an object file
// holding something other than what its name is the hash of (git does not check a loose object it
// reads). Only the tag's signature is out of the agent's reach. So nothing below a verified tag is
// taken from git's word: each object is hashed again and must be the one its parent names, from the
// commit the signed tag names down to the file.

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/samaritanark/agent-sandboxes/go/internal/config"
)

var oidRE = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func newHash(oid string) hash.Hash {
	if len(oid) == 64 {
		return sha256.New()
	}
	return sha1.New()
}

func hashObject(like, typ string, b []byte) string {
	h := newHash(like)
	fmt.Fprintf(h, "%s %d\x00", typ, len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// readObjects is the content of each object in oids, every one of type typ and hashed again.
func readObjects(repo, typ string, oids []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	if len(oids) == 0 {
		return out, nil
	}
	for _, o := range oids {
		if !oidRE.MatchString(o) {
			return nil, fmt.Errorf("invalid object id %q", o)
		}
	}
	cmd := VettingGit(repo, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(oids, "\n") + "\n")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	err = func() error {
		r := bufio.NewReader(pipe)
		for _, o := range oids {
			line, err := r.ReadString('\n')
			if err != nil {
				return fmt.Errorf("object %s: %w", o, err)
			}
			f := strings.Fields(line)
			if len(f) != 3 || f[0] != o || f[1] != typ {
				return fmt.Errorf("object %s is missing or not a %s", o, typ)
			}
			n, err := strconv.ParseInt(f[2], 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("object %s: bad size", o)
			}
			b, err := io.ReadAll(io.LimitReader(r, n+1)) // the content and a newline
			if err != nil || int64(len(b)) != n+1 {
				return fmt.Errorf("object %s: short read", o)
			}
			b = b[:n]
			if hashObject(o, typ, b) != o {
				return fmt.Errorf("object %s does not hold what its id names: the copy's .git was altered", o)
			}
			out[o] = b
		}
		return nil
	}()
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, err
	}
	return out, cmd.Wait()
}

// commitLinks is a commit's tree and parents.
func commitLinks(b []byte) (tree string, parents []string) {
	head, _, _ := bytes.Cut(b, []byte("\n\n"))
	for i, l := range strings.Split(string(head), "\n") {
		k, v, _ := strings.Cut(l, " ")
		switch {
		case i == 0 && k == "tree":
			tree = v
		case i > 0 && k == "parent":
			parents = append(parents, v)
		case i > 0:
			return tree, parents
		}
	}
	return tree, parents
}

// treeEntry is one entry of a tree object.
type treeEntry struct{ mode, name, oid string }

func parseTree(like string, b []byte) ([]treeEntry, error) {
	size := len(like) / 2
	var out []treeEntry
	for len(b) > 0 {
		sp, nul := bytes.IndexByte(b, ' '), bytes.IndexByte(b, 0)
		if sp < 0 || nul < sp || len(b) < nul+1+size {
			return nil, errors.New("malformed tree object")
		}
		out = append(out, treeEntry{string(b[:sp]), string(b[sp+1 : nul]), hex.EncodeToString(b[nul+1 : nul+1+size])})
		b = b[nul+1+size:]
	}
	return out, nil
}

// reaches is whether tip has commit among its ancestors (or is it), by the commits' own content:
// git's list of the commits between is only where to look.
func reaches(repo, commit, tip string) error {
	if commit == tip {
		return nil
	}
	list, ok := vgit(repo, "rev-list", commit+".."+tip)
	if !ok {
		return errors.New("git cannot list the commits since the attestation")
	}
	cs, err := readObjects(repo, "commit", strings.Fields(list))
	if err != nil {
		return err
	}
	seen, todo := map[string]bool{}, []string{tip}
	for len(todo) > 0 {
		c := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if c == commit {
			return nil
		}
		b, ok := cs[c]
		if !ok || seen[c] {
			continue
		}
		seen[c] = true
		_, ps := commitLinks(b)
		todo = append(todo, ps...)
	}
	return fmt.Errorf("commit %s is not an ancestor of %s", commit, tip)
}

// fileAt is the regular file at p in commit; ok is false when the commit has none there.
func fileAt(repo, commit, p string) (b []byte, ok bool, err error) {
	cs, err := readObjects(repo, "commit", []string{commit})
	if err != nil {
		return nil, false, err
	}
	id, _ := commitLinks(cs[commit])
	parts := strings.Split(p, "/")
	for i, name := range parts {
		ts, err := readObjects(repo, "tree", []string{id})
		if err != nil {
			return nil, false, err
		}
		es, err := parseTree(id, ts[id])
		if err != nil {
			return nil, false, err
		}
		found := false
		for _, e := range es {
			if e.name == name && (i < len(parts)-1) == (e.mode == "40000") && (e.mode == "40000" || strings.HasPrefix(e.mode, "100")) {
				id, found = e.oid, true
				break
			}
		}
		if !found {
			return nil, false, nil
		}
	}
	bs, err := readObjects(repo, "blob", []string{id})
	if err != nil {
		return nil, false, err
	}
	return bs[id], true, nil
}

// ignoreFingerprintsAt is the repo-root ignore file's fingerprints as commit has them.
func ignoreFingerprintsAt(repo, commit string) ([]string, error) {
	for _, name := range []string{config.RepoIgnoreName, config.RepoIgnoreFallback} {
		b, ok, err := fileAt(repo, commit, name)
		if err != nil {
			return nil, err
		}
		if ok {
			return config.StripIgnoreFileComments(b), nil
		}
	}
	return nil, nil
}

// configListAt is a YAML list of the repo's sandbox config as commit has it.
func configListAt(repo, commit, key string) ([]string, error) {
	b, ok, err := fileAt(repo, commit, repoConfigRel)
	if err != nil || !ok {
		return nil, err
	}
	f, err := os.CreateTemp(os.TempDir(), "sandbox-accept-src-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return config.ExtractYAMLList(f.Name(), key), nil
}

// headCommit is HEAD's commit id.
func headCommit(repo string) (string, error) {
	out, ok := vgit(repo, "rev-parse", "--verify", "HEAD^{commit}")
	if id := trimNL(out); ok && oidRE.MatchString(id) {
		return id, nil
	}
	return "", errors.New("cannot read HEAD")
}

// tagNames is the attested object, and the date, of a verified tag object, when it is an annotated
// tag of a commit whose own name is tag: a ref can be given any signed tag, a release's among them.
func tagNames(raw []byte, tag string) (commit, date string, ok bool) {
	head, _, _ := bytes.Cut(raw, []byte("\n\n"))
	l := strings.Split(string(head), "\n")
	if len(l) < 4 || l[1] != "type commit" || l[2] != "tag "+tag {
		return "", "", false
	}
	commit, isObj := strings.CutPrefix(l[0], "object ")
	if !isObj || !oidRE.MatchString(commit) {
		return "", "", false
	}
	if f := strings.Fields(l[3]); len(f) >= 3 && f[0] == "tagger" && allDigits.MatchString(f[len(f)-2]) {
		date = f[len(f)-2]
	}
	return commit, date, true
}

// cleanTree is whether repo's work tree is commit's: every file it has, as it has it, and no other
// that .gitignore does not name. git status cannot say so here: the copy's index and configuration
// can hide both (assume-unchanged, stat data that matches, status.showUntrackedFiles, info/exclude).
// A file may differ from its blob by CRLF line endings, or be the content a Git LFS pointer names.
func cleanTree(repo, commit string) (bool, error) {
	cs, err := readObjects(repo, "commit", []string{commit})
	if err != nil {
		return false, err
	}
	root, _ := commitLinks(cs[commit])
	type dir struct{ path, oid string }
	files := map[string]treeEntry{}
	for level := []dir{{"", root}}; len(level) > 0; {
		var ids []string
		want := map[string]bool{}
		for _, d := range level {
			if !want[d.oid] {
				want[d.oid] = true
				ids = append(ids, d.oid)
			}
		}
		ts, err := readObjects(repo, "tree", ids)
		if err != nil {
			return false, err
		}
		var next []dir
		for _, d := range level {
			es, err := parseTree(d.oid, ts[d.oid])
			if err != nil {
				return false, err
			}
			for _, e := range es {
				p := path.Join(d.path, e.name)
				if e.mode == "40000" {
					next = append(next, dir{p, e.oid})
				} else {
					files[p] = e
				}
			}
		}
		level = next
	}

	fsys, err := os.OpenRoot(repo)
	if err != nil {
		return false, err
	}
	defer fsys.Close()
	realDir := map[string]bool{".": true}
	var isDir func(p string) bool // a directory, reached through no link
	isDir = func(p string) bool {
		if v, ok := realDir[p]; ok {
			return v
		}
		st, err := fsys.Lstat(filepath.FromSlash(p))
		v := err == nil && st.IsDir() && isDir(path.Dir(p))
		realDir[p] = v
		return v
	}
	for p, e := range files {
		if e.mode == "160000" {
			continue // a submodule: its own repository
		}
		if !isDir(path.Dir(p)) {
			return false, nil
		}
		same, err := sameFile(fsys, repo, p, e)
		if err != nil || !same {
			return false, err
		}
	}

	gd, ok := vgit(repo, "rev-parse", "--absolute-git-dir")
	if !ok {
		return false, errors.New("cannot find the repository's git directory")
	}
	// with no index, every file .gitignore does not name is listed
	cmd := VettingGit(repo, "--git-dir="+trimNL(gd), "--work-tree="+repo, "-c", "core.ignoreCase=false",
		"ls-files", "--others", "--exclude-per-directory=.gitignore", "-z")
	cmd.Env = append(cmd.Env, "GIT_INDEX_FILE=/nonexistent/sandbox-index")
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("git cannot list the work tree's files: %w", err)
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		if _, ok := files[strings.TrimSuffix(p, "/")]; !ok {
			return false, nil
		}
	}
	return true, nil
}

// sameFile is whether the work tree's p is e.
func sameFile(fsys *os.Root, repo, p string, e treeEntry) (bool, error) {
	name := filepath.FromSlash(p)
	st, err := fsys.Lstat(name)
	if err != nil {
		return false, nil
	}
	if e.mode == "120000" {
		if st.Mode()&os.ModeSymlink == 0 {
			return false, nil
		}
		to, err := fsys.Readlink(name)
		return err == nil && hashObject(e.oid, "blob", []byte(to)) == e.oid, nil
	}
	if !st.Mode().IsRegular() || (st.Mode()&0o100 != 0) != (e.mode == "100755") {
		return false, nil
	}
	f, err := fsys.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if st, err = f.Stat(); err != nil || !st.Mode().IsRegular() {
		return false, err
	}
	h, content := newHash(e.oid), sha256.New()
	fmt.Fprintf(h, "blob %d\x00", st.Size())
	n, err := io.Copy(io.MultiWriter(h, content), f)
	if err != nil {
		return false, err
	}
	if n == st.Size() && hex.EncodeToString(h.Sum(nil)) == e.oid {
		return true, nil
	}
	bs, err := readObjects(repo, "blob", []string{e.oid})
	if err != nil {
		return false, err
	}
	blob := bs[e.oid]
	if len(blob) < 1024 && bytes.HasPrefix(blob, []byte("version https://git-lfs.github.com/spec/v1\n")) {
		return bytes.Contains(blob, []byte("\noid sha256:"+hex.EncodeToString(content.Sum(nil))+"\n")), nil
	}
	if n > int64(2*len(blob)) || bytes.IndexByte(blob, 0) >= 0 {
		return false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(2*len(blob))+1))
	if err != nil {
		return false, err
	}
	return bytes.Equal(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), blob), nil
}
