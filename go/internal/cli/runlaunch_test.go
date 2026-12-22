package cli

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/audit"
	"github.com/samaritanark/agent-sandboxes/go/internal/brokerseal"
	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
	"github.com/samaritanark/agent-sandboxes/go/internal/jqjson"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

type fakeSessions struct {
	started    []*sessionspec.Spec
	agentFiles []AgentFiles
	attached   [][]string
	stopped    []string
	startErr   error
	stopErr    error
	listErr    error
	allowed    []string
	allowErr   error
	attachErr  error
	ended      []EndedSession
}

func (f *fakeSessions) Ended() ([]EndedSession, error) { return f.ended, f.listErr }

func (f *fakeSessions) Start(s *sessionspec.Spec) error {
	f.started = append(f.started, s)
	return f.startErr
}
func (f *fakeSessions) Attach(id string, cmd []string) (int, error) {
	f.attached = append(f.attached, append([]string{id}, cmd...))
	return 0, f.attachErr
}
func (f *fakeSessions) Stop(id, reason string) error {
	f.stopped = append(f.stopped, id+" "+reason)
	return f.stopErr
}
func (f *fakeSessions) List() ([]SessionState, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []SessionState
	for _, s := range f.started {
		if live, _ := f.Live(s.ID); live {
			out = append(out, SessionState{ID: s.ID, State: "RUNNING"})
		}
	}
	return out, nil
}

func (f *fakeSessions) Allow(id string, names []string) (int, error) {
	if f.allowErr != nil {
		return 0, f.allowErr
	}
	f.allowed = append(f.allowed, id+" "+strings.Join(names, ","))
	return len(names), nil
}

func (f *fakeSessions) Live(id string) (bool, error) {
	for _, s := range f.started {
		if s.ID == id {
			for _, st := range f.stopped {
				if strings.HasPrefix(st, id+" ") {
					return false, nil
				}
			}
			return true, nil
		}
	}
	return false, nil
}

func launchEnv(t *testing.T) (Env, *fakeSessions, string) {
	home := t.TempDir()
	e := fixtureEnv("full", home, "", nil)
	e.RunHandoff = nil
	e.OrgBlockList = filepath.Join(home, "org.yaml")
	os.WriteFile(e.OrgBlockList, []byte("blocked_domains:\n  - \"*.pastebin.com\"\n"), 0o644)
	fs := &fakeSessions{}
	e.Launch = LaunchEnv{Sessions: fs,
		AgentImage: func(tag string) (string, error) {
			if tag != "sandbox:claude" {
				return "", errors.New("not preloaded")
			}
			return "docker.io/library/sandbox" + testDigest, nil
		},
		WorkspaceCopy:   func(string) (string, error) { return "", errors.New("no repos in this test") },
		VMMemoryMiB:     func() (int, error) { return 7936, nil },
		WriteAgentFiles: func(id string, f AgentFiles) error { fs.agentFiles = append(fs.agentFiles, f); return nil }}
	e.CredentialPresent = func(ref string) bool { return ref == "agent.claude" }
	e.CredentialBinding = func(ref string) (brokerseal.Binding, bool) {
		return brokerseal.Binding{Hosts: []string{"api.anthropic.com"}, Inject: "bearer"}, ref == "agent.claude"
	}
	return e, fs, home
}

// TestLaunchMemoryError: run stops before starting anything when the VM's memory is unreadable.
func TestLaunchMemoryError(t *testing.T) {
	e, fs, _ := launchEnv(t)
	e.Launch.VMMemoryMiB = func() (int, error) { return 0, errors.New("no meminfo") }
	var errb bytes.Buffer
	if rc := Run([]string{"run"}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "The VM's memory: no meminfo") || len(fs.started) != 0 {
		t.Errorf("%d %s", rc, errb.String())
	}
}

// TestLaunch: a tier 1 run starts the spec, shows v2's banner, attaches the agent with its pinned
// conversation id, and tears the session down when the attach ends.
func TestLaunch(t *testing.T) {
	e, fs, home := launchEnv(t)
	var out, errb bytes.Buffer
	if rc := Run([]string{"run", "--name", "demo"}, e, &out, &errb); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out.String(), errb.String())
	}
	if len(fs.started) != 1 || fs.started[0].Image != "docker.io/library/sandbox"+testDigest || len(fs.started[0].Mounts) != 2 {
		t.Fatalf("started %+v", fs.started)
	}
	// claude's credential, re-staged configuration, and (tier 1) session history
	sp, sess := fs.started[0], sessionspec.SessionStore+"/"+fs.started[0].ID
	if m := sp.Mounts; m[0] != (sessionspec.Mount{Kind: sessionspec.AgentConfig, Source: sess + "/agent-config", Target: "/home/agent/.claude"}) ||
		m[1] != (sessionspec.Mount{Kind: sessionspec.History, Source: sess + "/history", Target: "/home/agent/.claude/projects"}) {
		t.Errorf("mounts %+v", m)
	}
	if len(sp.Bindings) != 1 || sp.Bindings[0].Ref != "agent.claude" || sp.Bindings[0].EnvVar != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("bindings %+v", sp.Bindings)
	}
	if err := sp.Validate(sessionspec.Options{}); err != nil {
		t.Errorf("sandboxd refuses it: %v", err)
	}
	if len(fs.agentFiles) != 1 || string(fs.agentFiles[0].Config[".claude.json"]) != `{"hasCompletedOnboarding":true,"projects":{"/workspace":{"hasTrustDialogAccepted":true}}}`+"\n" || fs.agentFiles[0].HistoryKey != "" {
		t.Errorf("files %+v", fs.agentFiles)
	}
	if m := fs.started[0].Resources.MemoryMiB; m != 5632 { // scaled to the VM's 7936 MiB
		t.Errorf("agent memory %d", m)
	}
	id := fs.started[0].ID
	if len(fs.attached) != 1 || fs.attached[0][0] != id || fs.attached[0][1] != "claude" || len(fs.attached[0]) != 4 || fs.attached[0][2] != "--session-id" {
		t.Errorf("attached %q", fs.attached)
	}
	if strings.Join(fs.stopped, ",") != id+" operator stop" {
		t.Errorf("stopped %q", fs.stopped)
	}
	o := out.String()
	for _, want := range []string{"==> Starting session...\n", "  SANDBOX SESSION\n", "  Session    " + id + "\n", "  Name       demo\n",
		"  Agent      claude (Anthropic OAuth)\n", "  Repo       emptyDir (ephemeral)\n", "  Runtime    kata\n",
		"  Log        ~/logs/" + id + "\n", "==> Attaching to session (Ctrl-D or 'exit' to end)...\n",
		"==> Disconnected — tearing down session to free cluster resources...\n",
		"    Conversation history went with the session (tier 1 keeps none).\n"} {
		if !strings.Contains(o, want) {
			t.Errorf("missing %q in\n%s", want, o)
		}
	}
	_ = home
}

// TestLaunchKeepAliveAndDryRun: keep-alive leaves the session running with v2's trailer; a dry run
// prints the spec and starts nothing.
func TestLaunchKeepAliveAndDryRun(t *testing.T) {
	e, fs, _ := launchEnv(t)
	var out bytes.Buffer
	if rc := Run([]string{"run", "--keep-alive"}, e, &out, &bytes.Buffer{}); rc != 0 || len(fs.stopped) != 0 ||
		!strings.Contains(out.String(), "(pod kept alive).\n    Resume:  sandbox resume ses-") {
		t.Errorf("keep-alive: %d %q\n%s", rc, fs.stopped, out.String())
	}
	e, fs, _ = launchEnv(t)
	out.Reset()
	if rc := Run([]string{"run", "--dry-run"}, e, &out, &bytes.Buffer{}); rc != 0 || len(fs.started) != 0 ||
		!strings.Contains(out.String(), "==> DRY RUN — Session spec:\n{") || !strings.Contains(out.String(), "Dry run complete. No resources applied.") {
		t.Errorf("dry run: %d\n%s", rc, out.String())
	}
}

// TestLaunchRefusals: a start failure stops run with sandboxd's reason and nothing attached; an
// image the VM lacks, opencode, and infra tokens stop it before anything starts.
func TestLaunchRefusals(t *testing.T) {
	e, fs, _ := launchEnv(t)
	fs.startErr = errors.New("not admitted: memory")
	var errb bytes.Buffer
	if rc := Run([]string{"run"}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "failed to start: not admitted: memory") || len(fs.attached) != 0 {
		t.Errorf("start failure: %d %q", rc, errb.String())
	}
	// the record shows it ended, with why, not running
	if ents, _ := os.ReadDir(e.LogsDir); len(ents) == 1 {
		b, _ := os.ReadFile(filepath.Join(e.LogsDir, ents[0].Name(), "session.json"))
		if !strings.Contains(string(b), `"end_reason": "start-failed"`) || !strings.Contains(string(b), `"end_detail": "not admitted: memory"`) || strings.Contains(string(b), `"end_time": null`) {
			t.Errorf("record:\n%s", b)
		}
	} else {
		t.Errorf("logs: %v", ents)
	}
	e, fs, _ = launchEnv(t)
	errb.Reset()
	if rc := Run([]string{"run", "--agent", "codex"}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "No runnable image for agent 'codex'") || len(fs.started) != 0 {
		t.Errorf("no image: %d %q", rc, errb.String())
	}
}

// TestLaunchMCP: an MCP dependency's server reaches the agent's MCP configuration at its v3
// address, the configuration is written for sandboxd and mounted read-only, and the agent is
// started with v2's MCP flags.
func TestLaunchMCP(t *testing.T) {
	e, fs, home := launchEnv(t)
	os.MkdirAll(filepath.Join(home, ".sandbox", "profiles"), 0o755)
	os.WriteFile(filepath.Join(home, ".sandbox", "profiles", "m.yaml"), []byte("tier: 1\nmcps:\n  - everything-mcp\n"), 0o644)
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "config", "catalogue"), 0o755)
	cat, _ := os.ReadFile(filepath.Join("..", "..", "..", "config", "catalogue", "everything-mcp.yaml"))
	os.WriteFile(filepath.Join(root, "config", "catalogue", "everything-mcp.yaml"), cat, 0o644)
	e.SandboxRoot = root
	os.WriteFile(filepath.Join(root, "config", "catalogue", "pg.yaml"), []byte("name: pg\nkind: service\nimage: docker.io/library/postgres@sha256:"+strings.Repeat("b", 64)+"\nport: 5432\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".sandbox", "profiles", "m.yaml"), []byte("tier: 1\nmcps:\n  - everything-mcp\nservices:\n  - pg\n"), 0o644)
	var wrote string
	e.Launch.WriteMCPConfig = func(id string, b []byte) (string, error) { wrote = id + " " + string(b); return "", nil }
	var out, errb bytes.Buffer
	if rc := Run([]string{"run", "--profile", "m"}, e, &out, &errb); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out.String(), errb.String())
	}
	id := fs.started[0].ID
	if !strings.HasPrefix(wrote, id+" ") || !strings.Contains(wrote, `"everything-mcp"`) || !strings.Contains(wrote, `"http://everything-mcp.deps.sandbox.internal:3001/sse"`) || !strings.Contains(wrote, `"sse"`) {
		t.Errorf("config %q", wrote)
	}
	var mount *sessionspec.Mount
	for i, m := range fs.started[0].Mounts {
		if m.Kind == sessionspec.MCPConfig {
			mount = &fs.started[0].Mounts[i]
		}
	}
	if mount == nil || mount.Source != sessionspec.SessionStore+"/"+id+"/mcp" || mount.Target != "/home/agent/.sandbox-mcp" || !mount.ReadOnly {
		t.Errorf("mount %+v", mount)
	}
	if got := strings.Join(fs.attached[0], " "); !strings.HasSuffix(got, "--mcp-config /home/agent/.sandbox-mcp/config.json --strict-mcp-config") {
		t.Errorf("attach %q", got)
	}
	if strings.Contains(wrote, `"pg"`) {
		t.Errorf("a service registered as an MCP server: %q", wrote)
	}
	if len(fs.started[0].Dependencies) != 2 || fs.started[0].Dependencies[0].Name != "everything-mcp" ||
		strings.Join(fs.started[0].Dependencies[0].Args, " ") != "node dist/sse.js" || len(fs.started[0].Dependencies[0].Command) != 0 {
		t.Errorf("deps %+v", fs.started[0].Dependencies)
	}
}

// TestLaunchRuntime (deviation.RuntimeChoice): --runtime picks the session's runtime, runtime: in
// the operator's config.yaml is the default, kata otherwise; the spec carries it to sandboxd and the
// banner names it. Anything else stops run before anything starts, and the help lists the option.
func TestLaunchRuntime(t *testing.T) {
	defer deviation.Force(deviation.RuntimeChoice)()
	for _, c := range []struct {
		config string
		args   []string
		want   string
	}{
		{"", nil, "kata"},
		{"", []string{"--runtime", "gvisor"}, "gvisor"},
		{"runtime: gvisor\n", nil, "gvisor"},
		{"runtime: gvisor # faster on macOS\n", []string{"--runtime=kata"}, "kata"},
	} {
		e, fs, _ := launchEnv(t)
		if c.config != "" {
			os.MkdirAll(filepath.Dir(e.UserConfig), 0o755)
			os.WriteFile(e.UserConfig, []byte(c.config), 0o644)
		}
		var out, errb bytes.Buffer
		if rc := Run(append([]string{"run"}, c.args...), e, &out, &errb); rc != 0 {
			t.Fatalf("%q %q: %d\n%s", c.config, c.args, rc, errb.String())
		}
		if len(fs.started) != 1 || fs.started[0].Runtime != c.want || !strings.Contains(out.String(), "  Runtime    "+c.want+"\n") {
			t.Errorf("%q %q: want %s\n%s", c.config, c.args, c.want, out.String())
		}
		if err := fs.started[0].Validate(sessionspec.Options{}); err != nil {
			t.Errorf("sandboxd refuses it: %v", err)
		}
	}
	for _, c := range []struct{ config, arg, msg string }{
		{"", "--runtime=runc", "Unknown runtime 'runc' (--runtime). Use kata or gvisor."},
		{"runtime: runsc\n", "", "Unknown runtime 'runsc' (runtime: in ~/.sandbox/config.yaml). Use kata or gvisor."},
	} {
		e, fs, _ := launchEnv(t)
		os.MkdirAll(filepath.Dir(e.UserConfig), 0o755)
		os.WriteFile(e.UserConfig, []byte(c.config), 0o644)
		args := []string{"run"}
		if c.arg != "" {
			args = append(args, c.arg)
		}
		var errb bytes.Buffer
		if rc := Run(args, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), c.msg) || len(fs.started) != 0 {
			t.Errorf("%q: %d %q", args, rc, errb.String())
		}
	}
	e, _, _ := launchEnv(t)
	var out bytes.Buffer
	Run([]string{"run", "--help"}, e, &out, &bytes.Buffer{})
	if !strings.Contains(out.String(), "--keep-alive  ") || !strings.Contains(out.String(), "  --runtime <kata|gvisor>           Isolation runtime") ||
		strings.Index(out.String(), "--runtime") > strings.Index(out.String(), "--i-accept-unmasked-secrets") {
		t.Errorf("help:\n%s", out.String())
	}
}

// TestLaunchSharedTree: run checks for running sessions on the same repository before it starts
// the session (design 5.13), so the overlay's deny policy stops the launch.
func TestLaunchSharedTree(t *testing.T) {
	e, fs, home := launchEnv(t)
	repo := filepath.Join(home, "app")
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	e.Launch.WorkspaceCopy = func(string) (string, error) { return "/var/lib/sandbox/workspaces/0123456789abcdef", nil }
	other := "ses-20261127-220000-0002"
	os.MkdirAll(filepath.Join(e.LogsDir, other), 0o755)
	if _, err := audit.WriteSessionJSON(filepath.Join(e.LogsDir, other), audit.Session{ID: other, Agent: "claude", Tier: "2", Repos: []string{repo}}); err != nil {
		t.Fatal(err)
	}
	fs.started = append(fs.started, &sessionspec.Spec{ID: other})
	ov := filepath.Join(home, "overlay")
	os.MkdirAll(ov, 0o755)
	os.WriteFile(filepath.Join(ov, "config.yaml"), []byte("shared_tree_policy: deny\n"), 0o644)
	e.SandboxOverlay = ov
	var errb bytes.Buffer
	if rc := Run([]string{"run", "--repo", repo}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "shared_tree_policy: deny") || len(fs.started) != 1 {
		t.Errorf("%d %d\n%s", rc, len(fs.started), errb.String())
	}
}

// TestResumeRecreates: resuming a session that has stopped starts it again on sandboxd from its
// record, under its own ID and runtime, and resumes the agent's conversation; a session the
// record cannot rebuild (tier 3, opencode, a profile that binds secrets) says why and starts
// nothing.
func TestResumeRecreates(t *testing.T) {
	defer deviation.Force(deviation.RuntimeChoice)()
	e, fs, home := launchEnv(t)
	e.SessionPhase, e.RecreateSession, e.Attach = nil, nil, nil // sandboxd's, not v2's hooks
	var out, errb bytes.Buffer
	if rc := Run([]string{"run", "--runtime", "gvisor"}, e, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	id := fs.started[0].ID
	if len(fs.stopped) != 1 {
		t.Fatalf("stopped %q", fs.stopped)
	}
	out.Reset()
	errb.Reset()
	if rc := Run([]string{"resume", id}, e, &out, &errb); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out.String(), errb.String())
	}
	if len(fs.started) != 2 || fs.started[1].ID != id || fs.started[1].Runtime != "gvisor" {
		t.Fatalf("started %+v", fs.started)
	}
	last := fs.attached[len(fs.attached)-1]
	if len(last) != 4 || last[0] != id || last[1] != "claude" || last[2] != "--resume" || last[3] == "" {
		t.Errorf("attached %q", last)
	}
	if !strings.Contains(out.String(), "==> Recreating session "+id) {
		t.Errorf("%s", out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.LogsDir, id, "session.json")); !strings.Contains(string(b), `"recreated"`) {
		t.Error("no recreated event")
	}
	if rec, _ := sessionRecord(filepath.Join(e.LogsDir, id, "session.json")); jqRawField(rec, "end_time", "") == "" {
		t.Error("the session's end was not recorded again when it stopped")
	}

	// a profile that binds secrets cannot be rebuilt here
	os.MkdirAll(filepath.Join(home, ".sandbox", "profiles"), 0o755)
	os.WriteFile(filepath.Join(home, ".sandbox", "profiles", "sec.yaml"), []byte("tier: 1\nsecrets:\n  - API_TOKEN\n"), 0o644)
	sj := filepath.Join(e.LogsDir, id, "session.json")
	audit.SetField(filepath.Join(e.LogsDir, id), "profile", jqjson.Str("sec"))
	n := len(fs.started)
	errb.Reset()
	if rc := Run([]string{"resume", id}, e, &bytes.Buffer{}, &errb); rc != 1 || len(fs.started) != n ||
		!strings.Contains(errb.String(), "its profile 'sec' binds secrets") {
		t.Errorf("%d %d\n%s", rc, len(fs.started)-n, errb.String())
	}
	_ = sj
}

// TestAllowOnSandboxd: allow widens a running session on sandboxd (its gateway reloads) after the
// names pass the block lists, records them, and refuses a session that is not running.
func TestAllowOnSandboxd(t *testing.T) {
	e, fs, _ := launchEnv(t)
	e.SessionLive, e.ApplyPolicy = nil, nil
	var out, errb bytes.Buffer
	if rc := Run([]string{"run", "--keep-alive"}, e, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	id := fs.started[0].ID
	out.Reset()
	if rc := Run([]string{"allow", id, "--add-domain", "pypi.org"}, e, &out, &errb); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out.String(), errb.String())
	}
	if len(fs.allowed) != 1 || !strings.HasPrefix(fs.allowed[0], id+" ") || !strings.Contains(fs.allowed[0], "pypi.org") ||
		!strings.Contains(out.String(), "Applied: 1 new domain(s).") {
		t.Errorf("%q\n%s", fs.allowed, out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.LogsDir, id, "session.json")); !strings.Contains(string(b), `"pypi.org"`) {
		t.Error("the record does not list the domain")
	}
	// a blocked name never reaches sandboxd
	errb.Reset()
	if rc := Run([]string{"allow", id, "--add-domain", "x.pastebin.com"}, e, &bytes.Buffer{}, &errb); rc == 0 || len(fs.allowed) != 1 {
		t.Errorf("blocked: %d %q", rc, errb.String())
	}
	// a stopped session
	Run([]string{"stop", id}, e, &bytes.Buffer{}, &bytes.Buffer{})
	errb.Reset()
	if rc := Run([]string{"allow", id, "--add-domain", "example.org"}, e, &bytes.Buffer{}, &errb); rc != 1 || !strings.Contains(errb.String(), "not running") {
		t.Errorf("stopped: %d %q", rc, errb.String())
	}
}

// TestLaunchWarningPause: an interactive launch that printed warnings (the host's, passed in
// HostWarningsEnv, or its own) asks before it starts anything; declining, or input ending, starts
// nothing and records why. No warnings, or no terminal, does not wait.
func TestLaunchWarningPause(t *testing.T) {
	launch := func(tty bool, input, hostWarnings string) (int, *fakeSessions, Env, string) {
		e, fs, _ := launchEnv(t)
		e.StdinTTY, e.Stdin = tty, strings.NewReader(input)
		g := e.Getenv
		e.Getenv = func(k string) string {
			if k == HostWarningsEnv {
				return hostWarnings
			}
			return g(k)
		}
		var out, errb bytes.Buffer
		rc := Run([]string{"run"}, e, &out, &errb)
		return rc, fs, e, errb.String()
	}
	const ask = "==> 2 warnings above. Start the session? [Y/n] "
	for _, in := range []string{"\n", "y\n", "YES\n"} {
		if rc, fs, _, errs := launch(true, in, "2"); rc != 0 || len(fs.started) != 1 || !strings.Contains(errs, ask) {
			t.Errorf("%q: %d %d\n%s", in, rc, len(fs.started), errs)
		}
	}
	for _, in := range []string{"n\n", "no\n", "", "y"} {
		rc, fs, e, errs := launch(true, in, "2")
		if rc != 1 || len(fs.started) != 0 || !strings.Contains(errs, "not started") {
			t.Errorf("%q: %d %d\n%s", in, rc, len(fs.started), errs)
			continue
		}
		id := strings.Fields(errs[strings.Index(errs, "Session ses-")+len("Session "):])[0]
		if b, _ := os.ReadFile(filepath.Join(e.LogsDir, id, "session.json")); !strings.Contains(string(b), `"end_reason": "declined"`) {
			t.Errorf("%q: the record does not say it ended: %s", in, b)
		}
	}
	// one warning; no warnings; no terminal; a host count that is not a number
	if _, _, _, errs := launch(true, "\n", "1"); !strings.Contains(errs, "==> 1 warning above.") {
		t.Errorf("one: %s", errs)
	}
	for name, c := range map[string]struct {
		tty bool
		hw  string
	}{"none": {true, ""}, "no terminal": {false, "2"}, "garbage": {true, "x"}} {
		if rc, fs, _, errs := launch(c.tty, "n\n", c.hw); rc != 0 || len(fs.started) != 1 || strings.Contains(errs, "Start the session?") {
			t.Errorf("%s: %d %s", name, rc, errs)
		}
	}
	// the VM's own warnings count too
	e, _, _ := launchEnv(t)
	e.StdinTTY = true
	var errb bytes.Buffer
	c := &cmdCtx{env: e, stdout: &bytes.Buffer{}, stderr: &errb, stdin: bufio.NewReader(strings.NewReader("\n"))}
	c.warn("one")
	c.confirmWarnings(SessionRecord{ID: "ses-x"})
	if !strings.Contains(errb.String(), "==> 1 warning above.") {
		t.Errorf("own warning: %s", errb.String())
	}
}
