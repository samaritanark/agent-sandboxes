package gitindex

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
)

// MaxCleanFile is the largest file Clean hashes; a larger one counts as not clean.
const MaxCleanFile = 64 << 20

// BlobID is git's object id for a blob holding content.
func BlobID(content []byte, idLen int) []byte {
	h := newHash(idLen)
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return h.Sum(nil)
}

// Clean answers, for one work tree, whether git tracks a path unchanged: at stage 0, as a regular
// file whose mode and content are the file's own, so `git status` shows nothing for it and its
// content is in the repository's objects. The index is read natively, never by running git (the
// VM's copy is the agent's to write), and anything unexpected (no index, a malformed one, a link,
// a file too large) reads as not clean.
type Clean struct {
	root    *os.Root
	idLen   int
	entries map[string]Entry
}

// OpenClean reads worktree/.git/index. The result is never nil; Close it when done.
func OpenClean(worktree string) *Clean {
	c := &Clean{}
	root, err := os.OpenRoot(worktree)
	if err != nil {
		return c
	}
	c.root = root
	if st, err := root.Lstat(".git"); err != nil || !st.IsDir() {
		return c // a linked worktree's or submodule's .git file: not followed
	}
	st, err := root.Lstat(".git/index")
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxIndexBytes {
		return c
	}
	b, err := root.ReadFile(".git/index")
	if err != nil {
		return c
	}
	for _, idLen := range []int{20, 32} {
		if ix, err := ParseIndex(b, idLen); err == nil {
			c.idLen, c.entries = idLen, map[string]Entry{}
			for _, e := range ix.Entries {
				if e.Stage == 0 {
					c.entries[e.Path] = e
				}
			}
			break
		}
	}
	return c
}

// Close releases the work tree.
func (c *Clean) Close() {
	if c.root != nil {
		c.root.Close()
	}
}

// File reports whether rel (slash-separated, relative to the work tree) is tracked unchanged.
func (c *Clean) File(rel string) bool {
	e, ok := c.entries[rel]
	if !ok || e.IntentToAdd || (e.Mode != 0o100644 && e.Mode != 0o100755) {
		return false
	}
	st, err := c.root.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxCleanFile {
		return false
	}
	if (st.Mode()&0o111 != 0) != (e.Mode == 0o100755) {
		return false
	}
	b, err := c.root.ReadFile(rel)
	if err != nil {
		return false
	}
	return bytes.Equal(BlobID(b, c.idLen), e.ID)
}

// Dir reports whether the directory rel holds at least one file and nothing but files tracked
// unchanged (no link, no untracked or changed file, nothing else).
func (c *Clean) Dir(rel string) bool {
	if c.root == nil || c.entries == nil {
		return false
	}
	if st, err := c.root.Lstat(rel); err != nil || !st.IsDir() {
		return false
	}
	files := 0
	err := fs.WalkDir(c.root.FS(), rel, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !c.File(path.Clean(p)) {
			return fs.ErrInvalid
		}
		files++
		return nil
	})
	return err == nil && files > 0
}
