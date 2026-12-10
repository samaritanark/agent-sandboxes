package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

// onlyRecord is the session.json of the one session a test's launch recorded.
func onlyRecord(t *testing.T, e Env) string {
	t.Helper()
	ents, _ := os.ReadDir(e.LogsDir)
	if len(ents) != 1 {
		t.Fatalf("logs: %v", ents)
	}
	b, _ := os.ReadFile(filepath.Join(e.LogsDir, ents[0].Name(), "session.json"))
	return string(b)
}

// TestLaunchAbandonedEnds: a launch that stops after writing its record but before its session
// starts closes the record (deviation.AbandonedLaunchEnds), so `sandbox list` does not show it
// running forever: an error says why, and a dry run says so.
func TestLaunchAbandonedEnds(t *testing.T) {
	defer deviation.Force(deviation.AbandonedLaunchEnds)()
	e, fs, _ := launchEnv(t)
	if rc := Run([]string{"run", "--agent", "codex"}, e, &bytes.Buffer{}, &bytes.Buffer{}); rc != 1 || len(fs.started) != 0 {
		t.Fatalf("no image: %d", rc)
	}
	if r := onlyRecord(t, e); !strings.Contains(r, `"end_reason": "not-started"`) || !strings.Contains(r, `"end_detail": "No runnable image for agent 'codex'`) || strings.Contains(r, `"end_time": null`) {
		t.Errorf("no image record:\n%s", r)
	}
	e, _, _ = launchEnv(t)
	if rc := Run([]string{"run", "--dry-run"}, e, &bytes.Buffer{}, &bytes.Buffer{}); rc != 0 {
		t.Fatalf("dry run: %d", rc)
	}
	if r := onlyRecord(t, e); !strings.Contains(r, `"end_reason": "not-started"`) || !strings.Contains(r, `"end_detail": "dry run"`) {
		t.Errorf("dry run record:\n%s", r)
	}
	// a launch that records its own end keeps it: declined at the warning pause, or start-failed
	e, fs, _ = launchEnv(t)
	fs.startErr = errors.New("not admitted: memory")
	Run([]string{"run"}, e, &bytes.Buffer{}, &bytes.Buffer{})
	if r := onlyRecord(t, e); !strings.Contains(r, `"end_reason": "start-failed"`) {
		t.Errorf("start-failed record:\n%s", r)
	}
	// a started session's record is not closed by this; run's own teardown closes it
	e, _, _ = launchEnv(t)
	if rc := Run([]string{"run", "--keep-alive"}, e, &bytes.Buffer{}, &bytes.Buffer{}); rc != 0 {
		t.Fatalf("keep-alive: %d", rc)
	}
	if r := onlyRecord(t, e); !strings.Contains(r, `"end_time": null`) || strings.Contains(r, "not-started") {
		t.Errorf("a kept-alive session's record was closed:\n%s", r)
	}
}

// TestLaunchInterruptedEnds: Ctrl-C (or the terminal's connection dropping) at the warning pause
// closes the record as interrupted and exits with the signal's status; once the session starts,
// signals are left alone again.
func TestLaunchInterruptedEnds(t *testing.T) {
	defer deviation.Force(deviation.AbandonedLaunchEnds)()
	e, fs, _ := launchEnv(t)
	inR, inW := io.Pipe() // the operator never answers
	e.StdinTTY, e.Stdin = true, inR
	g := e.Getenv
	e.Getenv = func(k string) string {
		if k == HostWarningsEnv {
			return "1"
		}
		return g(k)
	}
	sigs := make(chan chan<- os.Signal, 1)
	stopped := make(chan struct{}, 1)
	e.Interrupts = func(ch chan<- os.Signal) func() {
		sigs <- ch
		return func() { stopped <- struct{}{} }
	}
	exited := make(chan int, 1)
	e.Exit = func(code int) { exited <- code }
	var errb lockedBuffer // the signal's goroutine writes to it too (os.Stderr in the VM)
	done := make(chan struct{})
	go func() { Run([]string{"run"}, e, &bytes.Buffer{}, &errb); close(done) }()
	ch := <-sigs
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(onlyRecord(t, e), `"start_time"`); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no record")
		}
	}
	ch <- syscall.SIGINT
	select {
	case code := <-exited:
		if code != 130 {
			t.Errorf("exit %d, want 130", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the interrupt did not end the launch")
	}
	if r := onlyRecord(t, e); !strings.Contains(r, `"end_reason": "not-started"`) || !strings.Contains(r, `"end_detail": "interrupted by SIGINT before the session started"`) {
		t.Errorf("record:\n%s", r)
	}
	inW.Close()
	<-done
	if len(fs.started) != 0 {
		t.Error("a session started")
	}

	// a launch that starts stops watching for signals
	e, _, _ = launchEnv(t)
	stopped = make(chan struct{}, 1)
	e.Interrupts = func(ch chan<- os.Signal) func() { return func() { stopped <- struct{}{} } }
	if rc := Run([]string{"run", "--keep-alive"}, e, &bytes.Buffer{}, &bytes.Buffer{}); rc != 0 {
		t.Fatalf("keep-alive: %d", rc)
	}
	select {
	case <-stopped:
	default:
		t.Error("the signal watch outlived the start")
	}
}

// TestLaunchAttachEndings: a session stopped from elsewhere while attached is not torn down again;
// a runtime that stopped responding is reported in plain words, then torn down as usual.
func TestLaunchAttachEndings(t *testing.T) {
	e, fs, _ := launchEnv(t)
	fs.attachErr = ErrSessionEnded
	var out, errb bytes.Buffer
	if rc := Run([]string{"run"}, e, &out, &errb); rc != 0 || len(fs.stopped) != 0 || !strings.Contains(out.String(), "was stopped while attached.") {
		t.Errorf("ended: %d %q\n%s\n%s", rc, fs.stopped, out.String(), errb.String())
	}
	e, fs, _ = launchEnv(t)
	fs.attachErr = ErrRuntimeUnresponsive
	out.Reset()
	errb.Reset()
	if rc := Run([]string{"run"}, e, &out, &errb); rc != 0 || len(fs.stopped) != 1 || !strings.Contains(errb.String(), "stopped responding: what you typed was no longer reaching the agent") {
		t.Errorf("unresponsive: %d %q\n%s", rc, fs.stopped, errb.String())
	}
}

// TestSessionIDArgs: stop and logs print their usage for -h/--help and refuse other flags, rather
// than reading them as a session ID (`sandbox stop --help` used to stop a session named --help).
func TestSessionIDArgs(t *testing.T) {
	defer deviation.Force(deviation.SessionIDArgs)()
	e, fs, _ := launchEnv(t)
	for _, cmd := range []string{"stop", "logs"} {
		for _, h := range []string{"--help", "-h"} {
			var out bytes.Buffer
			if rc := Run([]string{cmd, h}, e, &out, &bytes.Buffer{}); rc != 0 || out.String() != "Usage: sandbox "+cmd+" <SESSION_ID>\n" {
				t.Errorf("%s %s: %d %q", cmd, h, rc, out.String())
			}
		}
		// `stop <ID> --help` is help too: the session is not stopped
		var hout bytes.Buffer
		if rc := Run([]string{cmd, "ses-20261129-010934-8993", "--help"}, e, &hout, &bytes.Buffer{}); rc != 0 || hout.String() != "Usage: sandbox "+cmd+" <SESSION_ID>\n" {
			t.Errorf("%s ID --help: %d %q", cmd, rc, hout.String())
		}
		var errb bytes.Buffer
		if rc := Run([]string{cmd, "--force"}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "Unknown flag for '"+cmd+"': --force") {
			t.Errorf("%s --force: %d %q", cmd, rc, errb.String())
		}
	}
	if len(fs.stopped) != 0 {
		t.Errorf("stopped %q", fs.stopped)
	}
	if ents, _ := os.ReadDir(e.LogsDir); len(ents) != 0 {
		t.Errorf("records written: %v", ents)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// TestV3HelpCoversRunFlags: every option run's parser takes is in v3's run help, so a new flag
// cannot ship without it (--history-repo did, for want of a rebuilt image, and nothing checked).
func TestV3HelpCoversRunFlags(t *testing.T) {
	defer deviation.Force(deviation.V3Help)()
	src, err := os.ReadFile("run.go")
	if err != nil {
		t.Fatal(err)
	}
	e, _, _ := launchEnv(t)
	var out bytes.Buffer
	if rc := Run([]string{"run", "--help"}, e, &out, &bytes.Buffer{}); rc != 0 {
		t.Fatal(rc)
	}
	help := out.String()
	start := strings.Index(string(src), "func runDecide(")
	if start < 0 {
		t.Fatal("no runDecide in run.go")
	}
	body := string(src)[start:]
	body = body[:strings.Index(body, "\n}\n")]
	n := 0
	for _, f := range regexp.MustCompile(`"(--[a-z][a-z0-9-]+)"`).FindAllStringSubmatch(body, -1) {
		n++
		if !strings.Contains(help, "  "+f[1]+" ") && !strings.Contains(help, "  "+f[1]+"\n") {
			t.Errorf("run takes %s, but 'sandbox run --help' does not list it", f[1])
		}
	}
	if n < 15 {
		t.Fatalf("found only %d flags in runDecide: the test no longer reads the parser", n)
	}
}

// TestHomedirDeprecated: --homedir and SANDBOX_AGENT_HOME_OVERRIDE have no effect in v3, so a
// launch says so (the warning counts toward the pause before the session starts) and carries
// neither into the launch.
func TestHomedirDeprecated(t *testing.T) {
	defer deviation.Force(deviation.HomedirDeprecated)()
	e, fs, home := launchEnv(t)
	e.AgentHomeOverride = filepath.Join(home, "override")
	var errb bytes.Buffer
	if rc := Run([]string{"run", "--homedir", "~/agent-home"}, e, &bytes.Buffer{}, &errb); rc != 0 || len(fs.started) != 1 {
		t.Fatalf("%d %s", rc, errb.String())
	}
	for _, w := range []string{"WARN: --homedir has no effect in v3 and is deprecated", "WARN: SANDBOX_AGENT_HOME_OVERRIDE has no effect in v3"} {
		if !strings.Contains(errb.String(), w) {
			t.Errorf("missing %q in\n%s", w, errb.String())
		}
	}
	errb.Reset()
	e, _, _ = launchEnv(t)
	if Run([]string{"run"}, e, &bytes.Buffer{}, &errb); strings.Contains(errb.String(), "deprecated") {
		t.Errorf("warned without either:\n%s", errb.String())
	}
}
