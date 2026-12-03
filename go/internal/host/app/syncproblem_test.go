package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncengine"
)

// TestSyncProblems: a pass's problem is kept with the time it began, kept unchanged while it
// lasts, replaced when it changes, removed by a clean pass, and warned of by sync review.
func TestSyncProblems(t *testing.T) {
	state := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var errOut bytes.Buffer
	a := &app{env: Env{StateDir: state, Stderr: &errOut, Now: func() time.Time { return now }}}
	f := filepath.Join(state, "sync", "id1", ProblemFile)

	a.recordProblem("id1", "/r", syncengine.Report{Diverged: []string{"work"}}, nil)
	now = now.Add(time.Hour)
	a.recordProblem("id1", "/r", syncengine.Report{Diverged: []string{"work"}}, nil)
	ps := a.syncProblems()
	if len(ps) != 1 || !ps[0].Since.Equal(now.Add(-time.Hour)) {
		t.Fatalf("kept: %+v", ps)
	}
	if !a.printSyncProblems() || !strings.Contains(errOut.String(), "branch work of /r has moved apart") {
		t.Errorf("warning: %q", errOut.String())
	}

	a.recordProblem("id1", "/r", syncengine.Report{}, errors.New("VM scan: gone"))
	if ps := a.syncProblems(); len(ps) != 1 || ps[0].Error != "VM scan: gone" || len(ps[0].Diverged) != 0 || !ps[0].Since.Equal(now) {
		t.Fatalf("replaced: %+v", ps)
	}
	a.recordProblem("id1", "/r", syncengine.Report{}, nil)
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Error("a clean pass left the problem")
	}
	errOut.Reset()
	if a.printSyncProblems() || errOut.Len() != 0 {
		t.Errorf("warned of nothing: %q", errOut.String())
	}
}
