package syncengine

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/gitobj"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/gitref"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// maxCarried bounds how many files of one pass's branch updates showCarried holds.
const maxCarried = 200

// showCarried puts in the review list the files the work-tree sync would hold that the pass's
// branch updates have in their commits: the branch moved (nothing on the host ran), but checking it
// out writes them with no further question. A version the VM's work tree has too is that sync's.
func (e *Engine) showCarried(repo *gitref.Repo, state State, vm map[string]string, rules syncgate.Repo, rep *Report) error {
	if len(e.moved) == 0 || e.Store == nil {
		return nil
	}
	store, err := gitobj.Open(filepath.Join(repo.CommonDir, "objects"), repo.HashLen/2)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(e.Repo)
	if err != nil {
		return err
	}
	defer root.Close()
	n := 0
	for _, d := range e.moved {
		branch := strings.TrimPrefix(d.Ref, "refs/heads/")
		changed, err := treeChanges(store, commitTree(store, d.Old), commitTree(store, d.New), "", 0)
		if err != nil {
			e.note(fmt.Sprintf("branch %s: cannot tell what its commits change (%v); look before you check it out", branch, err))
			continue
		}
		for _, c := range changed {
			if class, _ := syncgate.Classify(c.path, e.Host, rules); class != syncgate.Quarantine || syncgate.IsMasked(c.path, e.Host, rules) {
				continue
			}
			key := "commit:" + c.path
			if state.Withheld[key] == c.id {
				continue
			}
			ch := syncgate.Change{Path: c.path, Op: syncgate.OpWrite, Exec: c.mode == "100755"}
			fp := ""
			if c.mode != "160000" {
				_, body, err := store.Read(c.id)
				if err != nil {
					return err
				}
				ch.Data, fp = body, syncgate.Fingerprint("file", body, ch.Exec, "")
				if c.mode == "120000" {
					ch.Op, ch.Data, ch.Target = syncgate.OpSymlink, nil, string(body)
					fp = syncgate.Fingerprint("link", nil, false, ch.Target)
				}
			}
			if cur, _, err := hostFP(root, c.path); fp != "" && (vm[c.path] == fp || err == nil && cur == fp) {
				continue
			}
			if n++; n > maxCarried {
				e.note(fmt.Sprintf("branch %s: its commits change more protected files than are listed; look before you check it out", branch))
				return nil
			}
			if _, err := e.Store.Put(e.Repo, ch, "in the commits of branch "+branch+", which is in your repository now: checking it out writes this file"); err != nil {
				return err
			}
			state.Withheld[key] = c.id
			rep.Quarantined = append(rep.Quarantined, c.path+" (in the commits of "+branch+")")
		}
	}
	return nil
}

type treeEntry struct{ path, mode, id string }

// commitTree is a commit's tree id, "" when there is none.
func commitTree(s *gitobj.Store, id string) string {
	if id == "" {
		return ""
	}
	kind, body, err := s.Read(id)
	if err != nil || kind != "commit" {
		return ""
	}
	line, _, _ := bytes.Cut(body, []byte("\n"))
	t, _ := strings.CutPrefix(string(line), "tree ")
	return t
}

func readTree(s *gitobj.Store, id string) (map[string]treeEntry, error) {
	out := map[string]treeEntry{}
	if id == "" {
		return out, nil
	}
	kind, b, err := s.Read(id)
	if err != nil {
		return nil, err
	}
	if kind != "tree" {
		return nil, fmt.Errorf("%s is a %s, not a tree", id, kind)
	}
	for len(b) > 0 {
		head, rest, ok := bytes.Cut(b, []byte{0})
		mode, name, ok2 := strings.Cut(string(head), " ")
		if n := len(id) / 2; !ok || !ok2 || len(rest) < n {
			return nil, fmt.Errorf("tree %s is malformed", id)
		} else {
			out[name] = treeEntry{name, mode, hex.EncodeToString(rest[:n])}
			b = rest[n:]
		}
	}
	return out, nil
}

// treeChanges is the files tree b has that a has not, or has otherwise, below prefix.
func treeChanges(s *gitobj.Store, a, b, prefix string, depth int) ([]treeEntry, error) {
	if a == b {
		return nil, nil
	}
	if depth > 200 {
		return nil, fmt.Errorf("directories nested too deep")
	}
	if b == "" {
		return nil, fmt.Errorf("a commit without a tree")
	}
	as, err := readTree(s, a)
	if err != nil {
		return nil, err
	}
	bs, err := readTree(s, b)
	if err != nil {
		return nil, err
	}
	var out []treeEntry
	for name, eb := range bs {
		ea := as[name]
		if ea.id == eb.id && ea.mode == eb.mode {
			continue
		}
		if eb.mode == "40000" || eb.mode == "040000" {
			if ea.mode != eb.mode {
				ea.id = ""
			}
			sub, err := treeChanges(s, ea.id, eb.id, prefix+name+"/", depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			continue
		}
		eb.path = prefix + name
		out = append(out, eb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, nil
}
