package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// labelRecords writes three session records: two over several repositories with the default name
// (one with a history repository), and one given --name.
func labelRecords(t *testing.T, logs string) {
	t.Helper()
	recs := map[string]string{
		"ses-20261210-141242-4234": `{"id":"ses-20261210-141242-4234","agent":"claude","tier":3,"name":"multi/claude",` +
			`"repos":["/w/narthex","/w/rbac","/w/teleport"],"history_repo":"/w/rbac","start_time":"2026-12-10T14:12:42Z",` +
			`"end_time":null,"runtime":"gvisor","allowed_domains":["api.anthropic.com","example.com","x.org"],` +
			`"events":[{"time":"2026-12-10T15:00:00Z","type":"allowlist-extended","message":"Added domains: example.com,x.org"},` +
			`{"time":"2026-12-10T15:01:00Z","type":"override","message":"other"}]}`,
		"ses-20261210-141245-e02d": `{"id":"ses-20261210-141245-e02d","agent":"claude","tier":3,"name":"multi/claude",` +
			`"repos":["/w/narthex","/w/stratum"],"start_time":"2026-12-10T14:12:45Z","end_time":"2026-12-10T15:00:00Z",` +
			`"end_reason":"stopped"}`,
		"ses-20261210-150000-aaaa": `{"id":"ses-20261210-150000-aaaa","agent":"claude","tier":3,"name":"multi/claude",` +
			`"repos":["/w/a","/w/b"],"start_time":"2026-12-10T15:00:00Z","end_time":"2026-12-10T15:01:00Z"}`,
		// one repository, named "multi/claude" with --name; no end recorded, and sandboxd does not know it
		"ses-20261210-160000-bbbb": `{"id":"ses-20261210-160000-bbbb","agent":"claude","tier":3,"name":"multi/claude",` +
			`"repos":["/w/solo"],"start_time":"2026-12-10T16:00:00Z","end_time":null}`,
	}
	for id, rec := range recs {
		if strings.HasSuffix(id, "aaaa") {
			rec = strings.Replace(rec, `"multi/claude"`, `"mine/claude"`, 1) // given with --name
		}
		os.MkdirAll(filepath.Join(logs, id), 0o755)
		if err := os.WriteFile(filepath.Join(logs, id, "session.json"), []byte(rec), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestListSessionLabels: list names a multi-repository session after its history repository, or
// else its first, with the count of the others; legacy keeps "multi/<agent>".
func TestListSessionLabels(t *testing.T) {
	e, fs, _ := launchEnv(t)
	labelRecords(t, e.LogsDir)
	fs.started = append(fs.started, &sessionspec.Spec{ID: "ses-20261210-141242-4234"})
	run := func() string {
		var out bytes.Buffer
		if rc := Run([]string{"list"}, e, &out, &bytes.Buffer{}); rc != 0 {
			t.Fatalf("list: %d", rc)
		}
		return out.String()
	}
	legacy := run()
	if strings.Contains(legacy, "rbac+2") || strings.Count(legacy, "multi/claude") != 4 {
		t.Errorf("legacy list:\n%s", legacy)
	}
	for _, d := range []deviation.ID{deviation.SessionLabels, deviation.HistoryRepo} {
		defer deviation.Force(d)()
	}
	got := run()
	for _, want := range []string{
		"ses-20261210-141242-4234   claude   3      rbac+2/claude   Running", // active table: the history repo
		"ses-20261210-141242-4234              claude      tier3   rbac+2/claude",
		"ses-20261210-141245-e02d              claude      tier3   narthex+1/claude", // no history repo: the first
		"mine/claude", // --name kept
	} {
		if !strings.Contains(got, want) {
			t.Errorf("list lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "multi/") != 1 || !strings.Contains(got, "ses-20261210-160000-bbbb              claude      tier3   multi/claude") {
		t.Errorf("list should say multi only for the one-repository session:\n%s", got)
	}
}

// TestStatusSession: status <ID> describes the session; legacy has no status command.
func TestStatusSession(t *testing.T) {
	e, fs, _ := launchEnv(t)
	labelRecords(t, e.LogsDir)
	fs.started = append(fs.started, &sessionspec.Spec{ID: "ses-20261210-141242-4234"})
	var lerr bytes.Buffer
	if rc := Run([]string{"status", "ses-20261210-141242-4234"}, e, &bytes.Buffer{}, &lerr); rc != 1 || !strings.Contains(lerr.String(), "not yet available") {
		t.Errorf("legacy status: %d %q", rc, lerr.String())
	}
	for _, d := range []deviation.ID{deviation.SessionLabels, deviation.HistoryRepo, deviation.SessionIDArgs, deviation.V3Help} {
		defer deviation.Force(d)()
	}
	status := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := Run(append([]string{"status"}, args...), e, &out, &errb)
		return rc, out.String(), errb.String()
	}
	rc, out, _ := status("ses-20261210-141242-4234")
	want := `Session:  ses-20261210-141242-4234
Name:     rbac+2/claude
Agent:    claude (tier 3, gvisor)
State:    Running
Started:  2026-12-10T14:12:42Z
Repos:    3
  /w/narthex
  /w/rbac  (history, --history-repo)
  /w/teleport
Allowlist: 3 domains
Added with 'sandbox allow':
  2026-12-10T15:00:00Z  example.com, x.org
`
	if rc != 0 || out != want {
		t.Errorf("status: %d\n%s\nwant\n%s", rc, out, want)
	}
	rc, out, _ = status("ses-20261210-141245-e02d")
	for _, w := range []string{"State:    ended 2026-12-10T15:00:00Z (stopped)\n", "Name:     narthex+1/claude\n",
		"  /w/stratum\n", "Allowlist: 0 domains\n", "Added with 'sandbox allow': none (sandbox allow ses-20261210-141245-e02d <domain>)\n"} {
		if rc != 0 || !strings.Contains(out, w) {
			t.Errorf("ended status lacks %q: %d\n%s", w, rc, out)
		}
	}
	if strings.Contains(out, "history") {
		t.Errorf("no history repo, but:\n%s", out)
	}
	if rc, out, _ := status("ses-20261210-160000-bbbb"); rc != 0 || !strings.Contains(out, "State:    not running (no end recorded)\n") {
		t.Errorf("unknown to sandboxd: %d\n%s", rc, out)
	}
	if rc, _, errb := status("ses-20991231-000000-ffff"); rc != 1 || !strings.Contains(errb, "Session not found: ses-20991231-000000-ffff") {
		t.Errorf("unknown: %d %q", rc, errb)
	}
	if rc, out, _ := status("--help"); rc != 0 || !strings.HasPrefix(out, "Usage: sandbox status [SESSION_ID]") {
		t.Errorf("--help: %d %q", rc, out)
	}
	if rc, _, errb := status("ses-20261210-141242-4234", "extra"); rc != 1 || !strings.Contains(errb, "Usage: sandbox status") {
		t.Errorf("extra arg: %d %q", rc, errb)
	}
}
