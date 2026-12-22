package app

// A repository's sync problem, kept while it lasts. The live sync prints nothing while a session
// runs (the terminal is the agent's), so a pass that fails, that leaves host changes out of the
// VM, or that finds a branch the two sides moved apart, says so in the repository's sync state
// directory; `sandbox sync review` shows it, and the
// first clean pass removes it.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncengine"
)

// ProblemFile is the problem's file in a repository's sync state directory.
const ProblemFile = "problem.json"

type syncProblem struct {
	Repo     string    `json:"repo"`
	Since    time.Time `json:"since"` // the first pass that had this problem
	Error    string    `json:"error,omitempty"`
	Unsynced []string  `json:"unsynced,omitempty"`
	Diverged []string  `json:"diverged,omitempty"` // branch names
}

// recordProblem keeps the problem of a pass (err, or rep.Unsynced) for repository repo (sync id),
// or removes it after a clean pass. The same problem pass after pass keeps its first time.
func (a *app) recordProblem(id, repo string, rep syncengine.Report, err error) {
	if a.env.StateDir == "" {
		return
	}
	f := filepath.Join(a.env.StateDir, "sync", id, ProblemFile)
	if err == nil && len(rep.Unsynced) == 0 && len(rep.Diverged) == 0 {
		os.Remove(f)
		return
	}
	now := time.Now
	if a.env.Now != nil {
		now = a.env.Now
	}
	diverged := append([]string(nil), rep.Diverged...)
	sort.Strings(diverged)
	p := syncProblem{Repo: repo, Since: now().UTC(), Unsynced: rep.Unsynced, Diverged: diverged}
	if err != nil {
		p.Error, p.Unsynced, p.Diverged = err.Error(), nil, nil
	}
	if b, rerr := os.ReadFile(f); rerr == nil {
		var old syncProblem
		if json.Unmarshal(b, &old) == nil && old.Error == p.Error && fmt.Sprint(old.Unsynced) == fmt.Sprint(p.Unsynced) &&
			fmt.Sprint(old.Diverged) == fmt.Sprint(p.Diverged) {
			return
		}
	}
	b, _ := json.Marshal(p)
	if os.MkdirAll(filepath.Dir(f), 0o700) != nil {
		return
	}
	tmp := f + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, f)
	}
}

// syncProblems lists the problems kept, by repository.
func (a *app) syncProblems() []syncProblem {
	files, _ := filepath.Glob(filepath.Join(a.env.StateDir, "sync", "*", ProblemFile))
	var out []syncProblem
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p syncProblem
		if json.Unmarshal(b, &p) == nil && p.Repo != "" {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Repo < out[j].Repo })
	return out
}

// printSyncProblems warns of each problem kept; it reports whether there were any.
func (a *app) printSyncProblems() bool {
	ps := a.syncProblems()
	for _, p := range ps {
		since := p.Since.Local().Format("2006-01-02 15:04:05")
		if p.Error != "" {
			fmt.Fprintf(a.env.Stderr, "WARNING: the sync of %s has failed since %s: %s\n", p.Repo, since, line(p.Error))
			continue
		}
		if len(p.Unsynced) > 0 {
			fmt.Fprintf(a.env.Stderr, "WARNING: the sync of %s has left changes out of the VM copy since %s:\n", p.Repo, since)
			for _, u := range p.Unsynced {
				fmt.Fprintf(a.env.Stderr, "  %s\n", line(u))
			}
		}
		for _, b := range p.Diverged {
			fmt.Fprintf(a.env.Stderr, "WARNING: branch %s of %s has moved apart in your checkout and the VM since %s.\n"+
				"  The VM keeps the agent's, which does not see yours, until you apply its update below or\n"+
				"  move your branch to match.\n", line(b), p.Repo, since)
		}
	}
	if len(ps) > 0 {
		fmt.Fprintln(a.env.Stderr)
	}
	return len(ps) > 0
}
