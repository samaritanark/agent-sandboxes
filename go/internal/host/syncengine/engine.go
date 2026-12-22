// Package syncengine is the host side of the workspace sync (design 5.6; our own engine, the
// owner's decision of 2026-11-25). One Sync call reconciles a host work tree with its VM copy
// three ways, against the fingerprints recorded at the last sync:
//
//   - changed on the host only: sent to the VM (masked paths never cross, rule 1);
//   - changed in the VM only: handed to the sync gate (applied, or quarantined for review);
//   - changed on both sides: the VM's version is quarantined as a conflict, the host's is kept.
//
// The VM side is hostile: every path it reports is re-validated and every fingerprint recomputed
// from the bytes received. This increment covers the work tree; .git is handled separately (the
// ref, index, and object rules) and skipped here.
package syncengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/gitref"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
	"github.com/samaritanark/agent-sandboxes/go/internal/syncproto"
)

// VM is the agent on the other end.
type VM interface {
	Call(h syncproto.Header, body []byte) (syncproto.Header, []byte, error)
}

// StreamVM talks to an agent over a pair of streams (the SSH session's stdin and stdout).
type StreamVM struct {
	W io.Writer
	R io.Reader
}

func (s *StreamVM) Call(h syncproto.Header, body []byte) (syncproto.Header, []byte, error) {
	if err := syncproto.Write(s.W, h, body); err != nil {
		return syncproto.Header{}, nil, err
	}
	return syncproto.Read(s.R)
}

// State is what the engine remembers between syncs, per repository.
type State struct {
	Base     map[string]string `json:"base"`     // path -> fingerprint both sides had at the last sync
	Withheld map[string]string `json:"withheld"` // path -> the VM fingerprint already quarantined
	// Placed: masked path -> the fingerprint of the committed version the sync put in the VM (the
	// host's own copy never crosses; see place)
	Placed map[string]string `json:"placed,omitempty"`
	Git    GitState          `json:"git"`
	// Unseen is the host versions the last launch's checks did not see (noteUnseen).
	Unseen map[string]string `json:"unseen,omitempty"`
	// Copy is the epoch of the VM copy this state was made against (Engine.Copy).
	Copy string `json:"copy,omitempty"`
}

// Engine syncs one repository.
type Engine struct {
	Repo string // the host work tree
	// ExecVectors are the team overlay's additions to the exec-vector list
	// (syncgate.OverlayExecVectors), held like the built-in ones
	ExecVectors []string
	Host        syncgate.Host
	StateFile   string
	Store       *syncgate.Store // the quarantine
	VM          VM
	// Copy is the VM copy's epoch, made when the copy was (a reinstalled VM, or a copy removed and
	// made again, has a new one). State made against another epoch describes a copy that is gone:
	// trusted, it would read every file the new copy lacks as a deletion in the VM and delete it
	// on the host. So it is set aside and the pass starts without a base, where a file only the
	// host has goes to the VM. "" (tests) keeps whatever state there is.
	Copy string

	// RestorePolicy puts the host's version of the repository's policy files (syncgate.PolicyFiles)
	// back in the VM after a change to them was held for review. The launch's gates read the VM's
	// copy, so without it an exception or setting a session's agent wrote there, though it never
	// reached the host, would loosen the next launch. The pass fails when it cannot. A live pass
	// leaves it off: the gates have run, and the agent would find its edits undone as it works.
	// Being the launch's pass, it also fails when a file that crossed before it was masked cannot be
	// taken out of the VM (unshare), and records what the gates will not see (noteUnseen).
	RestorePolicy bool

	// CacheFile keeps the host fingerprint cache across runs ("" keeps it for this Engine only), so
	// a launch's sync reads only the files that changed since the last one.
	CacheFile string

	cache       syncproto.FPCache // host fingerprints by stat data
	cacheLoaded bool
	cacheSaved  time.Time
	hostExec    []string // syncgate.RepoHostExec, read again every hostExecEvery
	hostExecAt  time.Time
	moved       []syncgate.RefDecision // the pass's branch updates applied to the host
	noted       map[string]bool        // notes already made (note)
	notes       []string               // the pass's notes from note

	// the pass's masked paths the host has as files, and their committed versions from the host's
	// index (readPlaced)
	placeWant map[string]bool
	placeBlob map[string]placedBlob
}

// hostExecEvery is how long a live sync uses the host's git configuration as it read it: the VM
// cannot change it, and each reading costs two git commands.
const hostExecEvery = 10 * time.Second

// cacheSaveEvery is how often a live sync writes its fingerprint cache (and at its end).
const cacheSaveEvery = 30 * time.Second

// Sync is one pass: it reconciles the host tree and the VM copy and reports what moved.
func (e *Engine) Sync() (Report, error) {
	if e.CacheFile != "" && !e.cacheLoaded {
		e.cache.LoadFile(e.CacheFile)
		e.cacheLoaded = true
	}
	rep, err := e.sync()
	if err == nil && e.CacheFile != "" && time.Since(e.cacheSaved) >= cacheSaveEvery {
		if e.cache.SaveFile(e.CacheFile) == nil {
			e.cacheSaved = time.Now()
		}
	}
	return rep, err
}

// SaveCache writes the fingerprint cache now, at the end of a run. Failing costs only time: the
// next run fingerprints the files again.
func (e *Engine) SaveCache() error {
	if e.CacheFile == "" || !e.cacheLoaded {
		return nil
	}
	return e.cache.SaveFile(e.CacheFile)
}

// Report is what one Sync did.
type Report struct {
	ToVM, ToHost, Quarantined, Conflicts []string
	Refused                              []string // VM-reported paths that were not valid
	Ledger                               []string // VM-origin ref and HEAD updates applied (audit)
	Restored                             []string // policy files put back as the host has them (RestorePolicy)
	Notes                                []string
	// Unsynced is the host changes the VM's sync agent refused this pass (vmRefusal), each tried
	// again next pass; unlike Notes, every pass reports them.
	Unsynced []string
	// Diverged is the branches both sides moved, apart, since the last sync: the VM keeps the
	// agent's, so it does not see the host's, until the operator settles the withheld update.
	Diverged []string
}

// Moved is whether the pass changed anything on either side (files, git state, quarantine).
func (r Report) Moved() bool {
	return len(r.ToVM)+len(r.ToHost)+len(r.Quarantined)+len(r.Conflicts)+len(r.Ledger) > 0
}

// IdleInterval is the live sync's wait after a pass, given the wait before it: the base interval
// after a pass that moved something, otherwise twice the last wait up to max. A repository nobody
// is changing is then polled every max, one that changes at the base interval again from its next
// pass; with dozens of repositories in a session most are idle (S8, 2026-11-29).
func IdleInterval(last, base, max time.Duration, moved bool) time.Duration {
	if moved || last < base {
		return base
	}
	return min(2*last, max)
}

func (e *Engine) load() (State, error) {
	fresh := func() State {
		return State{Unseen: map[string]string{}, Base: map[string]string{}, Withheld: map[string]string{}, Placed: map[string]string{}, Copy: e.Copy}
	}
	s := fresh()
	b, err := os.ReadFile(e.StateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("sync state %s: %w", e.StateFile, err)
	}
	if e.Copy != "" && s.Copy != e.Copy {
		return fresh(), nil
	}
	if s.Base == nil {
		s.Base = map[string]string{}
	}
	if s.Withheld == nil {
		s.Withheld = map[string]string{}
	}
	if s.Unseen == nil {
		s.Unseen = map[string]string{}
	}
	if s.Placed == nil {
		s.Placed = map[string]string{}
	}
	return s, nil
}

func (e *Engine) save(s State) error {
	b, _ := json.Marshal(s)
	if err := os.MkdirAll(filepath.Dir(e.StateFile), 0o700); err != nil {
		return err
	}
	tmp := e.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.StateFile)
}

// gitPhase opens the host's git directories (a linked worktree's two, or one) and runs the git
// rules on both sides' .git.
func (e *Engine) gitPhase(state *State, vm map[string]string, rules syncgate.Repo, rep *Report) error {
	repo, err := gitref.Open(e.Repo)
	if err != nil {
		rep.Notes = append(rep.Notes, "git state is not synced: "+err.Error())
		return nil
	}
	hg, err := openHostGit(repo)
	if err != nil {
		return err
	}
	defer hg.Close()
	vmGit := map[string]string{}
	for p, f := range vm {
		if inGit(p, e.Host) && strings.HasPrefix(p, ".git/") {
			vmGit[p] = f
		}
	}
	e.moved = nil
	if err := e.syncGit(hg, repo, state, hg.scan(&e.cache), vmGit, rules, rep); err != nil {
		return err
	}
	return e.showCarried(repo, *state, vm, rules, rep)
}

// inGit is a path the work-tree sync leaves to the git rules.
func inGit(p string, h syncgate.Host) bool {
	first, _, _ := strings.Cut(p, "/")
	return strings.EqualFold(first, ".git")
}

// hostScan fingerprints every file and symlink in the work tree, outside .git, through os.Root.
func (e *Engine) hostScan(root *os.Root) (map[string]string, error) {
	out := map[string]string{}
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p == "." {
			return nil
		}
		if d.IsDir() {
			if inGit(p, e.Host) {
				return fs.SkipDir
			}
			return nil
		}
		// the entry's stat data, which ReadDir took with fstatat on the directory it opened in the
		// root (no symlink followed): a second root.Lstat would resolve the whole path again
		st, err := d.Info()
		if err != nil {
			return nil
		}
		if f, ok := e.cache.Get(p, st); ok {
			out[p] = f
			return nil
		}
		f, _, err := hostFP(root, p)
		if err == nil {
			out[p] = f
			e.cache.Put(p, st, f)
		}
		return nil
	})
	return out, err
}

// Run syncs every interval until ctx ends, handing each pass's report (or error) to report. A
// failed pass is retried at the next interval; the state file keeps the last good pass.
func (e *Engine) Run(ctx context.Context, interval time.Duration, report func(Report, error)) {
	for {
		start := time.Now()
		rep, err := e.Sync()
		if report != nil {
			report(rep, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(NextPass(interval, time.Since(start))):
		}
	}
}

// NextPass is how long the live sync waits after a pass that took took: the interval, or twice the
// pass when that is longer, so a large repository (many of them in one session) is scanned at
// most a third of the time rather than without pause.
func NextPass(interval, took time.Duration) time.Duration {
	return max(interval, 2*took)
}

func hostFP(root *os.Root, p string) (string, []byte, error) {
	st, err := root.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	switch {
	case st.Mode()&fs.ModeSymlink != 0:
		t, err := root.Readlink(p)
		return syncproto.Fingerprint("link", nil, false, t), nil, err
	case st.Mode().IsRegular():
		if st.Size() > syncproto.MaxBody {
			// fingerprinted without being held; sent to the VM in parts (sendParts)
			f, err := root.Open(p)
			if err != nil {
				return "", nil, err
			}
			defer f.Close()
			fp, _, err := syncproto.FingerprintReader(f, st.Mode()&0o111 != 0)
			return fp, nil, err
		}
		b, err := root.ReadFile(p)
		return syncproto.Fingerprint("file", b, st.Mode()&0o111 != 0, ""), b, err
	case st.IsDir():
		return "dir", nil, nil
	}
	return "other", nil, nil
}

// sync runs one reconciliation.
func (e *Engine) sync() (rep Report, err error) {
	e.notes = nil
	defer func() { rep.Notes = append(rep.Notes, e.notes...) }()
	e.placeWant, e.placeBlob = map[string]bool{}, map[string]placedBlob{}
	state, err := e.load()
	if err != nil {
		return rep, err
	}
	masks, err := syncgate.RepoMaskedPaths(e.Repo)
	if err != nil {
		return rep, fmt.Errorf("cannot read the repository's masked paths, so nothing is synced: %w", err)
	}
	hooks, err := syncgate.RepoHooksPath(e.Repo)
	if err != nil {
		return rep, fmt.Errorf("cannot read the repository's hooks directory, so nothing is synced: %w", err)
	}
	if e.hostExecAt.IsZero() || time.Since(e.hostExecAt) > hostExecEvery {
		if e.hostExec, err = syncgate.RepoHostExec(e.Repo); err != nil {
			return rep, fmt.Errorf("cannot read what the repository's git configuration runs, so nothing is synced: %w", err)
		}
		e.hostExecAt = time.Now()
	}
	rules := syncgate.Repo{MaskedPaths: masks, HooksPath: hooks, HostExec: e.hostExec, ExecVectors: e.ExecVectors}
	root, err := os.OpenRoot(e.Repo)
	if err != nil {
		return rep, err
	}
	defer root.Close()
	host, err := e.hostScan(root)
	if err != nil {
		return rep, err
	}
	scan, _, err := e.VM.Call(syncproto.Header{Op: syncproto.OpScan, Large: true}, nil)
	if err != nil {
		return rep, fmt.Errorf("VM scan: %w", err)
	}
	if scan.Err != "" {
		return rep, fmt.Errorf("VM scan: %s", scan.Err)
	}
	vm := map[string]string{}
	for _, en := range scan.Entries {
		if _, err := syncgate.CleanPath(en.Path, e.Host); err != nil {
			rep.Refused = append(rep.Refused, en.Path)
			continue
		}
		vm[en.Path] = en.FP
	}

	paths := map[string]bool{}
	for _, m := range []map[string]string{host, vm, state.Base} {
		for p := range m {
			if !inGit(p, e.Host) {
				paths[p] = true
			}
		}
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	var batch []syncgate.Change
	vmFP := map[string]string{} // the VM fingerprint each batched change was read at
	for _, p := range sorted {
		b, h, v := state.Base[p], host[p], vm[p]
		if syncgate.IsMasked(p, e.Host, rules) {
			// Rule 1: never crosses. A VM version is kept for review (once), never written. The
			// committed version the sync placed there (place) is not the agent's.
			if strings.HasPrefix(h, "file:") {
				e.placeWant[p] = true
			}
			if v != "" && v != h && v != state.Placed[p] && !withheld(state, p, v) {
				c, got, err := e.fromVM(p, v, b)
				if errors.Is(err, errTooLarge) {
					state.Withheld[p] = v
				} else if err != nil {
					return rep, err
				}
				if c != nil && e.Store != nil {
					if _, err := e.Store.Put(e.Repo, *c, "masked path (never synced to the host)"); err != nil {
						return rep, err
					}
				}
				if c != nil {
					state.Withheld[p] = got
					rep.Quarantined = append(rep.Quarantined, p)
				}
			}
			if b != "" || v != "" && v == h && v != state.Placed[p] {
				if err := e.unshare(root, state, vm, p, &rep); err != nil {
					return rep, err
				}
			}
			continue
		}
		if !e.RestorePolicy && v == b && h != b && state.Unseen[p] == h {
			rep.Unsynced = append(rep.Unsynced, p+": the VM's copy had something else there when this session's checks ran, so they did not see your version; it goes to the VM at the next launch")
			continue
		}
		switch {
		case h == v:
			setBase(state, p, h)
			delete(state.Withheld, p)
		case v == b: // host only
			if h == "dir" || h == "other" {
				continue
			}
			fp, err := e.toVM(root, p, h, b)
			if refused(&rep, err) {
				continue
			}
			if err != nil {
				return rep, err
			}
			if fp == h { // otherwise the VM path changed meanwhile: next round
				setBase(state, p, h)
				rep.ToVM = append(rep.ToVM, p)
			} else if fp != "" && e.RestorePolicy {
				rep.Unsynced = append(rep.Unsynced, p+": the VM's copy has something else there")
			}
		case h == b: // VM only
			if withheld(state, p, v) {
				continue
			}
			c, got, err := e.fromVM(p, v, b)
			if errors.Is(err, errTooLarge) {
				e.tooLarge(state, p, v)
				continue
			}
			if err != nil {
				return rep, err
			}
			if c == nil {
				continue // the VM path changed again while being read; next round
			}
			batch = append(batch, *c)
			vmFP[p] = got
		default: // both
			if withheld(state, p, v) {
				continue
			}
			c, got, err := e.fromVM(p, v, b)
			if errors.Is(err, errTooLarge) {
				e.tooLarge(state, p, v)
				continue
			}
			if err != nil {
				return rep, err
			}
			if c == nil {
				continue
			}
			if e.Store != nil {
				if _, err := e.Store.Put(e.Repo, *c, "changed on the host and in the VM since the last sync (conflict)"); err != nil {
					return rep, err
				}
			}
			state.Withheld[p] = got
			rep.Conflicts = append(rep.Conflicts, p)
		}
	}
	// git state, by the ref, HEAD, index, and object rules
	if err := e.gitPhase(&state, vm, rules, &rep); err != nil {
		return rep, err
	}
	if err := e.place(state, vm, &rep); err != nil {
		return rep, err
	}
	if len(batch) > 0 {
		ap := &syncgate.Applier{Repo: e.Repo, Host: e.Host, Rules: rules,
			Quarantine: func(c syncgate.Change, why string) error {
				if e.Store == nil {
					return nil
				}
				_, err := e.Store.Put(e.Repo, c, why)
				return err
			}}
		outs, err := ap.Apply(batch)
		if err != nil {
			return rep, err
		}
		for _, o := range outs {
			if o.Applied {
				setBase(state, o.Path, vmFP[o.Path])
				delete(state.Withheld, o.Path)
				rep.ToHost = append(rep.ToHost, o.Path)
			} else {
				state.Withheld[o.Path] = vmFP[o.Path]
				rep.Quarantined = append(rep.Quarantined, o.Path)
			}
		}
	}
	if e.RestorePolicy {
		if err := e.restorePolicy(root, state, host, vm, rules, &rep); err != nil {
			e.save(state) // what was held stays noted, so the next try does not hold it again
			return rep, err
		}
		e.noteUnseen(state, host, vm, rules, rep)
	}
	return rep, e.save(state)
}

// unshare takes out of the VM a file that crossed before its path was masked: a mask hides a path
// by never sending it, and the guest's own file covers are not a boundary (under Kata it does not
// see them). The agent's version of such a file goes too, once held: it can have the host's
// content in it. A file the agent makes at a masked path afterwards is its own and stays.
func (e *Engine) unshare(root *os.Root, state State, vm map[string]string, p string, rep *Report) error {
	v := vm[p]
	fp, err := e.toVM(root, p, "", v)
	if err == nil && fp != "" {
		err = &vmRefusal{p + " changed in the VM while it was being removed"}
	}
	var r *vmRefusal
	if errors.As(err, &r) && !e.RestorePolicy {
		rep.Unsynced = append(rep.Unsynced, fmt.Sprintf("%s is masked now, but the copy the VM already had is still there: %v", p, err))
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s is masked, but the copy the VM already had could not be removed: %w", p, err)
	}
	setBase(state, p, "")
	delete(state.Withheld, p)
	delete(vm, p) // place may put git's version there
	if v != "" {
		rep.ToVM = append(rep.ToVM, p)
	}
	return nil
}

// noteUnseen records, at a launch, the host's files the VM's copy has something else in place of:
// the secret gate scans that copy, so it does not see them, and an agent that takes the other thing
// away later must not be sent the host's version by the live sync (sync).
func (e *Engine) noteUnseen(state State, host, vm map[string]string, rules syncgate.Repo, rep Report) {
	clear(state.Unseen)
	same := map[string]bool{}
	for _, ps := range [][]string{rep.ToVM, rep.ToHost, rep.Restored} {
		for _, p := range ps {
			same[p] = true
		}
	}
	for p, h := range host {
		if h != vm[p] && h != state.Base[p] && !same[p] && !syncgate.IsMasked(p, e.Host, rules) {
			state.Unseen[p] = h
		}
	}
}

// restorePolicy makes the VM's policy files the host's (Engine.RestorePolicy). What it replaces
// was held in this pass or an earlier one; a version that was not (it changed while being read)
// fails the pass, as anything else that leaves the VM's version in place does.
func (e *Engine) restorePolicy(root *os.Root, state State, host, vm map[string]string, rules syncgate.Repo, rep *Report) error {
	var differ []string
	for _, m := range []map[string]string{host, vm} {
		for p := range m {
			if syncgate.IsPolicy(p, e.Host) && host[p] != vm[p] {
				differ = append(differ, p)
			}
		}
	}
	sort.Strings(differ)
	sent := map[string]bool{} // by this pass, after the scan vm is from
	for _, p := range rep.ToVM {
		sent[p] = true
	}
	for i, p := range differ {
		if sent[p] || i > 0 && differ[i-1] == p { // (or in both maps)
			continue
		}
		h, v := host[p], vm[p]
		if syncgate.IsMasked(p, e.Host, rules) {
			if h = ""; v == "" || v == state.Placed[p] {
				continue // rule 1: the host's own version never crosses
			}
		}
		if v != state.Base[p] && !withheld(state, p, v) {
			return fmt.Errorf("%s changed in the VM while it was being synced", p)
		}
		fp, err := e.toVM(root, p, h, v)
		if err != nil {
			return fmt.Errorf("could not put the host's %s back in the VM's copy, which the launch's checks read: %w", p, err)
		}
		if fp != h {
			return fmt.Errorf("could not put the host's %s back in the VM's copy: it changed meanwhile", p)
		}
		if withheld(state, p, v) {
			rep.Restored = append(rep.Restored, p)
		}
		setBase(state, p, h)
		delete(state.Withheld, p)
	}
	return nil
}

// toVM sends the host's version of p (fingerprint h) to the VM, on condition that the VM still has
// base there. It returns the VM's fingerprint afterwards.
func (e *Engine) toVM(root *os.Root, p, h, base string) (string, error) {
	return e.toVMFrom(root, p, p, h, base)
}

// toVMFrom is toVM for a host file at hostRel in root that the VM holds at p (git state, whose
// host location can differ from its place in the VM's .git).
func (e *Engine) toVMFrom(root *os.Root, hostRel, p, h, base string) (string, error) {
	req := syncproto.Header{Path: p, Base: base}
	var body []byte
	switch {
	case h == "":
		req.Op = syncproto.OpDelete
	case strings.HasPrefix(h, "link:"):
		req.Op, req.Target = syncproto.OpSymlink, strings.TrimPrefix(h, "link:")
	default:
		fp, data, err := hostFP(root, hostRel)
		if err != nil {
			return "", err
		}
		if fp != h {
			return "", nil // changed while syncing: next round
		}
		if data == nil && strings.HasPrefix(fp, "file:") {
			return e.sendParts(root, hostRel, p, h, base)
		}
		req.Op, body, req.Exec = syncproto.OpWrite, data, strings.HasSuffix(h, ":x")
	}
	r, _, err := e.VM.Call(req, body)
	if err != nil {
		return "", fmt.Errorf("VM %s %s: %w", req.Op, p, err)
	}
	if r.Err != "" {
		return "", &vmRefusal{fmt.Sprintf("VM %s %s: %s", req.Op, p, r.Err)}
	}
	return r.FP, nil
}

// vmRefusal is the VM's sync agent refusing one change (its answer carried an error), as against
// the connection failing: the pass notes it, leaves the path's base as it was, so the next pass
// tries again, and goes on with the other paths, rather than failing whole and saving nothing.
type vmRefusal struct{ msg string }

func (e *vmRefusal) Error() string { return e.msg }

// refused records err in rep.Unsynced and reports true when it is a vmRefusal, for the caller to
// go on.
func refused(rep *Report, err error) bool {
	var r *vmRefusal
	if !errors.As(err, &r) {
		return false
	}
	rep.Unsynced = append(rep.Unsynced, r.msg)
	return true
}

// fromVM reads the VM's version of p and returns it as a change for the gate, with the
// fingerprint recomputed from what was received (the VM's own report is not trusted). nil when
// the path changed again since the scan.
func (e *Engine) fromVM(p, v, base string) (*syncgate.Change, string, error) {
	c := &syncgate.Change{Path: p, Base: base}
	if v == "" {
		c.Op = syncgate.OpDelete
		return c, "", nil
	}
	r, body, err := e.VM.Call(syncproto.Header{Op: syncproto.OpRead, Path: p}, nil)
	if err != nil {
		return nil, "", fmt.Errorf("VM read %s: %w", p, err)
	}
	if r.Err != "" {
		return nil, "", fmt.Errorf("VM read %s: %s", p, r.Err)
	}
	if r.TooLarge {
		return nil, "", errTooLarge
	}
	var got string
	switch {
	case strings.HasPrefix(r.FP, "link:"):
		c.Op, c.Target = syncgate.OpSymlink, r.Target
		got = syncproto.Fingerprint("link", nil, false, r.Target)
	case strings.HasPrefix(r.FP, "file:"):
		c.Op, c.Data, c.Exec = syncgate.OpWrite, body, strings.HasSuffix(r.FP, ":x")
		got = syncproto.Fingerprint("file", body, c.Exec, "")
	case r.FP == "":
		c.Op = syncgate.OpDelete
	default:
		return nil, "", nil // a directory or special file where a file was: left for review next round
	}
	if got != v {
		return nil, "", nil
	}
	return c, got, nil
}

// errTooLarge: the VM's version of a path is larger than the host's gate takes (MaxBody), so it
// stays in the VM; the pass notes it once per version (State.Withheld) and goes on.
var errTooLarge = errors.New("larger than the sync's per-file limit")

// partSize is the size of each part sendParts sends.
const partSize = 16 << 20

// sendParts sends the host's file at hostRel (fingerprint h, larger than a message) to the VM's p
// in parts, on condition that the VM still has base there. The fingerprint is taken again as the
// parts are read, and nothing more is sent once it differs (the file changed meanwhile: next
// round). An older sync agent refuses the operation: the file is then not synced, with a note.
func (e *Engine) sendParts(root *os.Root, hostRel, p, h, base string) (string, error) {
	f, err := root.Open(hostRel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := st.Size()
	if size > syncproto.MaxLarge {
		e.note(fmt.Sprintf("not synced to the VM: %s is larger than %d GiB", p, syncproto.MaxLarge>>30))
		return "", nil
	}
	sum := sha256.New()
	buf := make([]byte, partSize)
	for off := int64(0); off < size; {
		n, err := io.ReadFull(f, buf[:min(int64(partSize), size-off)])
		if err != nil {
			return "", nil // shorter than it was: changed meanwhile, next round
		}
		sum.Write(buf[:n])
		if off+int64(n) == size {
			got := "file:" + hex.EncodeToString(sum.Sum(nil))
			if strings.HasSuffix(h, ":x") {
				got += ":x"
			}
			if got != h {
				return "", nil // changed while being read: next round
			}
		}
		req := syncproto.Header{Op: syncproto.OpWritePart, Path: p, Base: base, FP: h, Offset: off, Size: size,
			Exec: strings.HasSuffix(h, ":x")}
		r, _, err := e.VM.Call(req, buf[:n])
		if err != nil {
			return "", fmt.Errorf("VM write-part %s: %w", p, err)
		}
		if strings.HasPrefix(r.Err, "unknown operation") {
			e.note(fmt.Sprintf("not synced to the VM: %s is larger than %d MiB and the VM's sync agent cannot take it in parts (an older image)", p, syncproto.MaxBody>>20))
			return "", nil
		}
		if r.Err != "" {
			return "", &vmRefusal{fmt.Sprintf("VM write-part %s: %s", p, r.Err)}
		}
		if r.Conflict {
			return r.FP, nil
		}
		off += int64(n)
		if off == size {
			return r.FP, nil
		}
	}
	return "", nil
}

// tooLarge records that the VM's version v of p is too large to bring to the host: it is noted
// once, and not read again until it changes.
func (e *Engine) tooLarge(state State, p, v string) {
	state.Withheld[p] = v
	e.note(fmt.Sprintf("not synced to the host: %s changed in the VM and is larger than %d MiB; it stays in the VM's copy", p, syncproto.MaxBody>>20))
}

// note adds a note to the pass being made, once per text for the engine's life.
func (e *Engine) note(n string) {
	if e.noted == nil {
		e.noted = map[string]bool{}
	}
	if !e.noted[n] {
		e.noted[n] = true
		e.notes = append(e.notes, n)
	}
}

// withheld: this VM version of p was already quarantined (a deletion has the empty fingerprint,
// so presence in the map is what counts, not the zero value).
func withheld(s State, p, v string) bool {
	w, ok := s.Withheld[p]
	return ok && w == v
}

func setBase(s State, p, fp string) {
	if fp == "" {
		delete(s.Base, p)
	} else {
		s.Base[p] = fp
	}
}

// placedBlob is a masked file's committed version: the blob the host's index names for it.
type placedBlob struct {
	data []byte
	exec bool
}

// place puts in the VM, for each masked file that git tracks, the version git has (the blob the
// host's index names), never the host's own file (rule 1 holds: that content is in the
// repository's objects, which the VM has, so it reveals nothing git show would not). Without it
// the VM's git saw the tracked file deleted, and agents kept offering to restore it (S8,
// 2026-12-10). A version the agent made is left alone; a placed one goes when the host stops
// having the file or git stops tracking it.
func (e *Engine) place(state State, vm map[string]string, rep *Report) error {
	paths := map[string]bool{}
	for p := range e.placeWant {
		paths[p] = true
	}
	for p := range state.Placed {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		v, prev := vm[p], state.Placed[p]
		want := "" // placeBlob holds only paths the host has as files (placeWant)
		b, tracked := e.placeBlob[p]
		if tracked {
			want = syncproto.Fingerprint("file", b.data, b.exec, "")
		}
		switch {
		case want != "" && v == want:
			state.Placed[p] = want
		case want != "" && (v == "" || v == prev):
			r, _, err := e.VM.Call(syncproto.Header{Op: syncproto.OpWrite, Path: p, Base: v, Exec: b.exec}, b.data)
			if err != nil {
				return fmt.Errorf("VM write %s: %w", p, err)
			}
			if r.Err != "" {
				rep.Unsynced = append(rep.Unsynced, fmt.Sprintf("VM write %s: %s", p, r.Err))
				continue
			}
			if r.FP == want {
				state.Placed[p] = want
				rep.ToVM = append(rep.ToVM, p)
			}
		case want == "" && prev != "" && v == prev:
			r, _, err := e.VM.Call(syncproto.Header{Op: syncproto.OpDelete, Path: p, Base: v}, nil)
			if err != nil {
				return fmt.Errorf("VM delete %s: %w", p, err)
			}
			if r.Err != "" {
				rep.Unsynced = append(rep.Unsynced, fmt.Sprintf("VM delete %s: %s", p, r.Err))
				continue
			}
			delete(state.Placed, p)
			rep.ToVM = append(rep.ToVM, p)
		case want == "" && prev != "":
			delete(state.Placed, p) // the agent's version now: left alone
		}
	}
	return nil
}
