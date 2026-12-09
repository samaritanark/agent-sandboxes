package app

// The agents' history on the host (owner decision 2026-11-30): the VM keeps each agent's tier 2
// and 3 conversations per repository set, and the host keeps a copy of that store in
// ~/.sandbox/agent-history, exchanged before and after each run and resume and every few minutes
// while one is attached (internal/historysync). With ~/.sandbox synced between machines, a
// conversation started on one can be resumed on another; on any machine, it outlives a rebuilt VM.
// The repository set's key is chosen here, from where each repository sits below the home (or
// as history-key: in ~/.sandbox/config.yaml says), so that it is the same on every machine.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/historysync"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// The in-VM commands of the exchange (cmd/sandbox-vm/historysync.go).
const (
	HistoryStateCmd = "__history-state"
	HistoryPutCmd   = "__history-put"
	HistoryGetCmd   = "__history-get"
	HistoryBaseCmd  = "__history-base"
)

// HistoryKeyEnv is the launch's history key (cli.HistoryKeyEnv).
const HistoryKeyEnv = "SANDBOX_HISTORY_KEY"

// HistoryDir is the host's copy, under ~/.sandbox.
const HistoryDir = "agent-history"

// historyEvery is how often an attached session's history is exchanged, so that a machine that
// sleeps or loses power keeps all but the last few minutes.
const historyEvery = 5 * time.Minute

// maxHistoryState bounds the VM's list of its files.
const maxHistoryState = 64 << 20

// historyKeyMode is history-key: in ~/.sandbox/config.yaml (home, remote, or path; home when
// unset). An unknown value is warned about once and read as home.
func (a *app) historyKeyMode() string {
	switch m := a.configScalar("history-key"); m {
	case "", "home":
		return "home"
	case "remote", "path":
		return m
	default:
		fmt.Fprintf(a.env.Stderr, "WARNING: history-key: %q in ~/.sandbox/config.yaml is not home, remote, or path; using home.\n", m)
		a.warned++
		return "home"
	}
}

// historyID is repository repo's history ID (historysync.ID) under mode.
func (a *app) historyID(repo, mode string) string {
	p := repo
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	switch mode {
	case "remote":
		if u, err := a.git(p, "remote", "get-url", "origin"); err == nil {
			if id := historysync.RemoteIdentity(u); id != "" {
				return historysync.ID(id)
			}
		}
		// no origin: known by where it sits, as by default
	case "path":
		return historysync.ID(historysync.PathIdentity(filepath.ToSlash(p)))
	}
	if home := a.env.Home; home != "" {
		if r, err := filepath.EvalSymlinks(home); err == nil {
			home = r
		}
		if rel, err := filepath.Rel(home, p); err == nil && rel != "." && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return historysync.ID(historysync.HomeIdentity(filepath.ToSlash(rel)))
		}
	}
	return historysync.ID(historysync.PathIdentity(filepath.ToSlash(p)))
}

// historyKeys is the launch setting that names repos' history key (nothing for no repos), and,
// when the VM kept their history under another key before (its own repository IDs), the move
// from that one ("OLD:NEW") for the exchange before the launch.
//
// With historyRepo (one of repos, `run --history-repo`), the key is that repository's alone, as if
// it were launched by itself, so the repositories mounted beside it for context do not change it.
func (a *app) historyKeys(repos []string, historyRepo string) (env, rekey []string) {
	if len(repos) == 0 {
		return nil, nil
	}
	for _, r := range repos {
		if historyRepo != "" && r == historyRepo {
			repos = []string{historyRepo}
			break
		}
	}
	mode := a.historyKeyMode()
	ids := make([]string, 0, len(repos))
	old := make([]string, 0, len(repos))
	oldKnown := true
	for _, r := range repos {
		ids = append(ids, a.historyID(r, mode))
		id, err := syncgate.RepoID(r) // the VM's name for its copy, which its old key was made of
		oldKnown = oldKnown && err == nil
		old = append(old, id)
	}
	key := historysync.Key(ids)
	env = []string{HistoryKeyEnv + "=" + key}
	if oldKnown {
		if o := historysync.Key(old); o != key {
			rekey = []string{o + ":" + key}
		}
	}
	return env, rekey
}

// historyStore is the host's copy.
func (a *app) historyStore() string { return filepath.Join(a.env.StateDir, HistoryDir) }

// historyMu keeps exchanges one at a time (the periodic one and the last).
var historyMu sync.Mutex

// syncHistory exchanges the history with the VM. Problems are warnings (none when quiet, while a
// session holds the terminal): the history stays where it is, and the next exchange tries again.
func (a *app) syncHistory(ep driver.SSHEndpoint, quiet bool, rekey ...string) {
	historyMu.Lock()
	defer historyMu.Unlock()
	if err := a.exchangeHistory(a.ctx, ep, quiet, rekey); err != nil && !quiet && a.ctx.Err() == nil {
		fmt.Fprintf(a.env.Stderr, "WARNING: could not sync the agents' history with the sandbox VM: %v\n", err)
	}
}

func (a *app) exchangeHistory(ctx context.Context, ep driver.SSHEndpoint, quiet bool, rekey []string) error {
	if a.env.StateDir == "" {
		return nil
	}
	out, err := a.env.Transport.Output(ctx, ep, append([]string{VMCommand, HistoryStateCmd}, rekey...), maxHistoryState)
	if err != nil {
		return err
	}
	st, err := parseHistoryState(out)
	if err != nil {
		return fmt.Errorf("the sandbox VM's list of its history is invalid: %v", err)
	}
	dir := a.historyStore()
	_, serr := os.Lstat(dir)
	fresh := errors.Is(serr, fs.ErrNotExist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, rk := range rekey { // the VM made the same move before it listed its files
		old, key, _ := strings.Cut(rk, ":")
		if err := historysync.Rekey(root, old, key, -1); err != nil {
			return fmt.Errorf("%s: %v", a.tilde(dir), err)
		}
	}
	host, err := historysync.Scan(root)
	if err != nil {
		return fmt.Errorf("%s: %v", a.tilde(dir), err)
	}
	plan := historysync.Reconcile(host, st.Files, st.Base, fresh)
	if plan.Guarded > 0 && !quiet {
		fmt.Fprintf(a.env.Stderr, "WARNING: %d history file(s) are gone from one side since the last sync, too many to be the agent's own cleanup; they were copied back instead of deleted (%s).\n",
			plan.Guarded, a.tilde(dir))
	}
	if plan.Empty() && sameEntries(plan.Base, st.Base) {
		return nil
	}
	var pushed, deletedVM, pulled, deletedHost int
	if len(plan.Push)+len(plan.DeleteVM) > 0 {
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(historysync.WriteTar(pw, root, plan.Push, plan.DeleteVM)) }()
		var outb bytes.Buffer
		var errb strings.Builder
		rc, err := a.env.Transport.Run(ctx, ep, []string{VMCommand, HistoryPutCmd}, pr, &outb, &errb, false)
		pr.Close() // ends the writer if the VM stopped reading
		if err == nil && rc != 0 {
			err = errors.New(strings.TrimSpace(errb.String()))
		}
		if err != nil {
			return fmt.Errorf("sending: %v", err)
		}
		var kept int
		fmt.Sscan(outb.String(), &pushed, &deletedVM, &kept)
	}
	if len(plan.Pull) > 0 {
		req, _ := json.Marshal(plan.Pull)
		pr, pw := io.Pipe()
		done := make(chan error, 1)
		var res historysync.Result
		go func() {
			var err error
			res, err = historysync.Sink{Root: root, UID: -1}.Apply(pr, false)
			if err == nil {
				_, err = io.Copy(io.Discard, pr)
			}
			pr.CloseWithError(err) // a refused transfer stops the VM's side too
			done <- err
		}()
		var errb strings.Builder
		rc, err := a.env.Transport.Run(ctx, ep, []string{VMCommand, HistoryGetCmd}, bytes.NewReader(req), pw, &errb, false)
		pw.Close()
		aerr := <-done
		if err == nil && rc != 0 {
			err = errors.New(strings.TrimSpace(errb.String()))
		}
		if err == nil {
			err = aerr
		}
		if err != nil {
			return fmt.Errorf("receiving: %v", err)
		}
		pulled = res.Written
	}
	sink := historysync.Sink{Root: root, UID: -1}
	for _, p := range plan.DeleteHost {
		ok, err := sink.Delete(p)
		if err != nil {
			return err
		}
		if ok {
			deletedHost++
		}
	}
	if plan.Base == nil {
		plan.Base = []historysync.Entry{} // "[]", not null
	}
	base, _ := json.Marshal(plan.Base)
	var errb strings.Builder
	rc, err := a.env.Transport.Run(ctx, ep, []string{VMCommand, HistoryBaseCmd}, bytes.NewReader(base), io.Discard, &errb, false)
	if err == nil && rc != 0 {
		err = errors.New(strings.TrimSpace(errb.String()))
	}
	if err != nil {
		return fmt.Errorf("recording the exchange: %v", err)
	}
	if !quiet && pushed+deletedVM+pulled+deletedHost > 0 {
		fmt.Fprintf(a.env.Stdout, "==> Agent history: %d file(s) to the sandbox VM, %d to %s", pushed, pulled, a.tilde(dir))
		if deletedVM+deletedHost > 0 {
			fmt.Fprintf(a.env.Stdout, ", %d deleted", deletedVM+deletedHost)
		}
		fmt.Fprintln(a.env.Stdout)
	}
	return nil
}

// parseHistoryState reads the VM's State strictly.
func parseHistoryState(b []byte) (historysync.State, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var st historysync.State
	if err := dec.Decode(&st); err != nil {
		return st, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return st, errors.New("trailing data")
	}
	if st.Files == nil || st.Base == nil {
		return st, errors.New("a field is missing")
	}
	if err := historysync.CheckEntries(st.Files); err != nil {
		return st, err
	}
	return st, historysync.CheckEntries(st.Base)
}

func sameEntries(a, b []historysync.Entry) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// historyWhileAttached exchanges the history every historyEvery until the returned stop is
// called; stop waits for an exchange under way.
func (a *app) historyWhileAttached(ep driver.SSHEndpoint) (stop func()) {
	ctx, cancel := context.WithCancel(a.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(historyEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				historyMu.Lock()
				a.exchangeHistory(ctx, ep, true, nil)
				historyMu.Unlock()
			}
		}
	}()
	return func() { cancel(); <-done }
}
