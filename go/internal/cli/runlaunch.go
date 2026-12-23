package cli

// The launch half of `sandbox run` (cmd_run Steps 8 to 12): in v2 the CLI applied a network policy
// and a pod, waited for it, attached with `kubectl exec -it`, and tore the session down when the
// attach ended. In v3 it hands sandboxd one session spec and attaches through it; sandboxd builds
// the session (network, gateway, microVMs) and holds its lease while the terminal is attached.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/agents"
	"github.com/samaritanark/agent-sandboxes/go/internal/audit"
	"github.com/samaritanark/agent-sandboxes/go/internal/bashcompat"
	"github.com/samaritanark/agent-sandboxes/go/internal/catalogue"
	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// The ways an attach can end other than by the agent's command (sandboxd's ErrSessionEnded and
// ErrRuntimeUnresponsive, which the VM's Sessions return as these).
var (
	// ErrSessionEnded: the session was stopped from elsewhere while attached; it is gone.
	ErrSessionEnded = errors.New("the session was stopped while attached")
	// ErrRuntimeUnresponsive: the session's runtime stopped serving it, so its input was no
	// longer read; sandboxd detached the terminal and left the session for a stop.
	ErrRuntimeUnresponsive = errors.New("the session's runtime stopped responding")
)

// attached reports how an attach ended, and whether the session is already gone (stopped from
// elsewhere), so there is nothing for run to tear down.
func (c *cmdCtx) attached(id string, err error) (gone bool) {
	switch {
	case err == nil:
	case errors.Is(err, ErrSessionEnded):
		c.out("")
		c.out("==> Session %s was stopped while attached.", id)
		return true
	case errors.Is(err, ErrRuntimeUnresponsive):
		c.warn("The session's runtime stopped responding: what you typed was no longer reaching the agent, so the terminal was detached.")
	default:
		c.warn("%v", err)
	}
	return false
}

// Sessions is sandboxd as run uses it.
type Sessions interface {
	// Start builds the session a spec describes; it returns once the agent's microVM runs.
	Start(spec *sessionspec.Spec) error
	// Attach runs cmd in the session's agent microVM with the CLI's own terminal and returns its
	// exit status.
	Attach(id string, cmd []string) (int, error)
	// Stop ends a session.
	Stop(id, reason string) error
	// Live is whether sandboxd holds the session and it has not ended.
	Live(id string) (bool, error)
	// Allow adds names to a running session's allowlist (its gateway reloads; `sandbox allow`)
	// and returns how many were new.
	Allow(id string, names []string) (int, error)
	// List is every session sandboxd holds that has not ended, with its state (sandboxd's:
	// REQUESTED, ADMITTED, STARTING, RUNNING, STOPPING, FAILED).
	List() ([]SessionState, error)
	// Ended is every session sandboxd knows that has ended.
	Ended() ([]EndedSession, error)
}

// SessionState is one session as sandboxd reports it.
type SessionState struct{ ID, State string }

// EndedSession is one session sandboxd ended, when, and why.
type EndedSession struct {
	ID, Reason string
	At         time.Time
}

// LaunchEnv is what run needs from the VM to launch: sandboxd, the pinned agent images, and the
// workspace copies. Each is nil in the differential tests, where RunHandoff stands in.
type LaunchEnv struct {
	Sessions Sessions
	// AgentImage is the image an agent's tag names, pinned by digest (the image's preloaded
	// baseline, design 5.3).
	AgentImage func(tag string) (string, error)
	// WorkspaceCopy is the VM copy of a repository the run names (design 5.6).
	WorkspaceCopy func(repo string) (string, error)
	// WriteMCPConfig writes the agent's MCP configuration for session id where sandboxd mounts it
	// from (its session directory) and returns that directory; nil refuses MCP dependencies.
	WriteMCPConfig func(id string, content []byte) (string, error)
	// WriteGitConfig writes the session's git identity files into its directory, at GitDir.
	WriteGitConfig func(id string, files map[string][]byte) error
	// WriteKubeconfig writes the agent's kubeconfig into the session's directory, at KubeDir/config.
	WriteKubeconfig func(id string, cfg []byte) error
	// RefreshCredential has the broker renew an agent's OAuth login (sandboxd's broker-refresh) and
	// returns its access token's expiry (Unix seconds).
	RefreshCredential func(ref string) (int64, error)
	// PrepareAgentHome makes an unbrokered agent's home at a tier (sessionspec.AgentHomePath),
	// writes each seed file it does not have yet, checks the agent's own settings, and returns
	// warnings for the operator (OQ-01).
	PrepareAgentHome func(agent string, tier int, seed map[string][]byte) ([]string, error)
	// WriteAgentFiles writes a session's agent configuration and makes its history directory
	// (setUpAgent); nil refuses agents that need them.
	WriteAgentFiles func(id string, f AgentFiles) error
	// VMMemoryMiB is the VM's memory, which the agent's default limit scales with; nil means
	// v2's fixed 6 GiB.
	VMMemoryMiB func() (int, error)
}

// agentDesc and tierDesc are print_session_banner's descriptions.
var agentDesc = map[string]string{"claude": "claude (Anthropic OAuth)", "codex": "codex (OpenAI OAuth)",
	"opencode": "opencode (vLLM proxy)", "copilot": "copilot (GitHub OAuth)", "grok": "grok (xAI OAuth)"}
var tierDesc = map[string]string{"1": "1 — Ephemeral", "2": "2 — Project", "3": "3 — Infra"}

// banner is print_session_banner. The runtime line names the session's runtime (Kata unless it
// asked for gVisor), not v2's gVisor.
func (c *cmdCtx) banner(s LaunchSpec, rec SessionRecord) {
	or := func(m map[string]string, k string) string {
		if v, ok := m[k]; ok {
			return v
		}
		return k
	}
	sep := "  ────────────────────────────────────────────────"
	row := func(k, v string) { c.out("  %-9s  %s", k, v) }
	c.out("%s", sep)
	c.out("  SANDBOX SESSION")
	c.out("%s", sep)
	row("Session", rec.ID)
	if s.Name != "" {
		row("Name", s.Name)
	}
	row("Agent", or(agentDesc, s.Agent))
	row("Tier", or(tierDesc, s.Tier))
	if s.Profile != "" {
		row("Profile", s.Profile)
	}
	if s.Overlay != "" {
		row("Overlay", c.tilde(s.Overlay))
	}
	switch len(s.Repos) {
	case 0:
		row("Repo", "emptyDir (ephemeral)")
	case 1:
		row("Repo", c.tilde(s.Repos[0]))
	default:
		row("Repos", fmt.Sprintf("%d mounted under /workspace:", len(s.Repos)))
		for _, r := range s.Repos {
			c.out("             /workspace/%s  ←  %s", bashcompat.Basename(r), c.tilde(r))
		}
	}
	row("Egress", fmt.Sprintf("%s + tier%s (%d domains)", s.Agent, s.Tier, rec.DomainCount))
	rt := s.Runtime
	if rt == "" {
		rt = sessionspec.RuntimeKata
	}
	row("Runtime", rt)
	row("Log", c.tilde(rec.LogDir))
	c.out("%s", sep)
}

// agentCommand is the command run attaches: the agent, its inner-sandbox flags, and its pinned
// conversation id.
func agentCommand(agent, sessionID string) []string {
	cmd := append([]string{agent}, strings.Fields(agents.SandboxFlags(agent))...)
	if sessionID != "" {
		cmd = append(cmd, agents.SessionIDFlag(agent), sessionID)
	}
	return cmd
}

// launch is cmd_run Steps 8 to 12 on sandboxd.
func (c *cmdCtx) launch(s LaunchSpec, rec SessionRecord) {
	l := c.env.Launch
	mcp, started := c.startSession(s, rec)
	if !started {
		return
	}
	c.out("")
	c.banner(s, rec)
	c.out("")
	c.out("==> Attaching to session (Ctrl-D or 'exit' to end)...")
	cmd := agentCommand(s.Agent, rec.AgentSessionID)
	if mcp != "" {
		cmd = append(cmd, agents.MCPLaunchArgs(s.Agent)...)
	}
	if _, err := l.Sessions.Attach(rec.ID, cmd); c.attached(rec.ID, err) {
		return
	}
	c.out("")
	if s.KeepAlive {
		c.out("==> Disconnected from session %s (pod kept alive).", rec.ID)
		c.out("    Resume:  sandbox resume %s", rec.ID)
		c.out("    Stop:    sandbox stop %s", rec.ID)
		c.out("    Logs:    %s", rec.LogDir)
		return
	}
	c.out("==> Disconnected — tearing down session to free cluster resources...")
	c.stopSession(rec.ID)
	c.out("")
	c.closingHistory(s.Agent, s.Tier)
}

// startSession builds the session's spec and starts it on sandboxd (run, and resume's recreate).
// It returns the agent's MCP configuration ("" for none), and whether the session started (a dry
// run prints the spec instead).
func (c *cmdCtx) startSession(s LaunchSpec, rec SessionRecord) (mcp string, started bool) {
	l := c.env.Launch
	// what this build cannot launch yet says so before anything is built
	c.out("==> Building pod manifest...")
	tag := strings.TrimPrefix(rec.Image, "docker.io/library/")
	image, err := l.AgentImage(tag)
	if err != nil {
		c.die("No runnable image for agent '%s' (tier %s): %v", s.Agent, s.Tier, err)
	}
	in := SpecInputs{Image: image, WorkspaceCopy: l.WorkspaceCopy}
	if l.VMMemoryMiB != nil {
		if in.VMMemoryMiB, err = l.VMMemoryMiB(); err != nil {
			c.die("The VM's memory: %v", err)
		}
	}
	spec, err := c.buildSpec(s, rec, in)
	if err != nil {
		c.die("%v", err)
	}
	for _, l := range c.l7Rules(spec) {
		c.out("%s", l)
	}
	for _, l := range c.bindSecrets(spec, s, rec) {
		c.out("%s", l)
	}
	if s.Agent == "opencode" {
		c.bindOpencode(spec, s)
	}
	for _, l := range c.hostEndpoints(spec) {
		c.out("%s", l)
	}
	var kubeconfig []byte
	if len(s.Kube) > 0 {
		var lines []string
		kubeconfig, lines = c.bindKube(spec, s.Kube)
		for _, l := range lines {
			c.out("%s", l)
		}
		spec.Mounts = append(spec.Mounts, sessionspec.Mount{Kind: sessionspec.Kubeconfig,
			Source: sessionspec.SessionStore + "/" + rec.ID + "/" + KubeDir, Target: KubeconfigDir, ReadOnly: true})
		spec.Env = append(spec.Env, sessionspec.EnvVar{Name: "KUBECONFIG", Value: KubeconfigPath})
	}
	agentFiles := c.setUpAgent(spec, s, rec)
	gitFiles, gitLine := c.gitIdentityFiles(spec, s)
	if gitLine != "" {
		c.out("%s", gitLine)
	}
	mcp = c.mcpConfig(s, rec)
	if mcp != "" {
		spec.Mounts = append(spec.Mounts, sessionspec.Mount{Kind: sessionspec.MCPConfig,
			Source: sessionspec.SessionStore + "/" + rec.ID + "/" + MCPDir, Target: agents.MCPConfigDir, ReadOnly: true})
	}
	for _, l := range c.registryWarnings(spec) {
		if strings.HasPrefix(l, "WARNING:") {
			c.warned++
		}
		c.errOut("%s", l)
	}
	c.checkSharedTrees(s, rec)
	if s.DryRun {
		b, _ := json.MarshalIndent(spec, "", "  ")
		c.out("")
		c.out("==> DRY RUN — Session spec:")
		c.out("%s", b)
		c.out("")
		c.out("Dry run complete. No resources applied.")
		c.endPending("dry run")
		return mcp, false
	}
	if agentFiles != nil {
		if l.WriteAgentFiles == nil {
			c.die("'run' needs the sandbox VM's session store for the agent's configuration.")
		}
		if err := l.WriteAgentFiles(rec.ID, *agentFiles); err != nil {
			c.die("could not stage the agent's configuration and history: %v", err)
		}
	}
	if gitFiles != nil {
		if l.WriteGitConfig == nil {
			c.die("'run' needs the sandbox VM's session store for the git identity.")
		}
		if err := l.WriteGitConfig(rec.ID, gitFiles); err != nil {
			c.die("could not write the session's git identity: %v", err)
		}
	}
	if kubeconfig != nil {
		if l.WriteKubeconfig == nil {
			c.die("'run' with --infra-kubeconfig needs the sandbox VM's session store.")
		}
		if err := l.WriteKubeconfig(rec.ID, kubeconfig); err != nil {
			c.die("could not write the session's kubeconfig: %v", err)
		}
	}
	if mcp != "" {
		if l.WriteMCPConfig == nil {
			c.die("'run' with MCP dependencies needs the sandbox VM's session store.")
		}
		if _, err := l.WriteMCPConfig(rec.ID, []byte(mcp)); err != nil {
			c.die("could not write the session's MCP configuration: %v", err)
		}
	}
	c.confirmWarnings(rec)
	c.out("==> Starting session...")
	if err := l.Sessions.Start(spec); err != nil {
		if isDir(rec.LogDir) { // the record shows the session ended, not running
			audit.UpdateEndTime(rec.LogDir, c.stamp())
			audit.RecordEndReason(rec.LogDir, "start-failed", firstErrLine(err))
		}
		c.die("Session %s failed to start: %v", rec.ID, err)
	}
	c.startedLaunch()
	return mcp, true
}

// MCPDir is where in the session's directory its MCP configuration goes (sandboxd's
// daemon.MCPDir, which removes it with the session).
const MCPDir = "mcp"

// mcpConfig is the agent's MCP configuration for the launch's MCP dependencies (v2's
// render_agent_mcp_config), each at its v3 address: the gateway forwards
// <name>.deps.sandbox.internal:<port> to the dependency's microVM (design 5.8.6). "" when there are
// none.
func (c *cmdCtx) mcpConfig(s LaunchSpec, rec SessionRecord) string {
	var records []string
	for _, d := range rec.Dependencies {
		if d.Kind != "mcp" {
			continue
		}
		url := "http://" + d.Name + ".deps.sandbox.internal:" + d.Port + catalogue.Field(d.Path, "mcp_path", "/mcp")
		records = append(records, d.Name+"|"+catalogue.Field(d.Path, "mcp_transport", "http")+"|"+url)
	}
	if len(records) == 0 {
		return ""
	}
	cfg, err := agents.RenderMCPConfig(s.Agent, records)
	if err != nil {
		c.die("%v", err)
	}
	return cfg
}

// closingHistory says where the agent's conversation history is (design 5.7): with an adapter,
// in the VM per agent, tier, and repository set, or gone with a tier 1 session; for copilot and
// grok, in their home in the VM per tier; otherwise v2's line.
func (c *cmdCtx) closingHistory(agent, tierV string) {
	if _, ok := unbrokered[agent]; ok {
		c.out("    Conversation history is kept in %s's home in the sandbox VM for tier %s.", agent, tierV)
		c.out("    To continue: start a new %s session at tier %s and use the agent's /resume command.", agent, tierV)
		return
	}
	if _, ok := adapters[agent]; !ok {
		c.out("    Conversation history preserved in ~/.sandbox/agent-home/%s/", agent)
		c.out("    To continue: start a new session and use the agent's /resume command.")
		return
	}
	if tierV == "1" {
		c.out("    Conversation history went with the session (tier 1 keeps none).")
		return
	}
	c.out("    Conversation history is kept in the sandbox VM for this agent, tier %s, and repository.", tierV)
	c.out("    To continue: start a new session at tier %s on the same repository and use the agent's /resume command.", tierV)
}

// HostWarningsEnv is how many warnings the host binary printed for this launch before handing it
// to the sandbox VM (the cluster-admin check, for one), so the pause counts them too.
const HostWarningsEnv = "SANDBOX_HOST_WARNINGS"

// confirmWarnings stops an interactive launch that printed warnings before the session starts:
// the agent's screen covers the terminal once it attaches, so warnings would otherwise be read
// only after the session. Nothing has started yet; declining ends the launch with its record
// saying so. A launch without a terminal (a script, CI) does not wait.
func (c *cmdCtx) confirmWarnings(rec SessionRecord) {
	n := c.warned
	if h, err := strconv.Atoi(c.env.Getenv(HostWarningsEnv)); err == nil && h > 0 && h < 1000 {
		n += h
	}
	if n == 0 || !c.env.StdinTTY || c.stdin == nil {
		return
	}
	word := "warnings"
	if n == 1 {
		word = "warning"
	}
	fmt.Fprintf(c.stderr, "\n==> %d %s above. Start the session? [Y/n] ", n, word)
	l, err := c.stdin.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(l)); err == nil && (a == "" || a == "y" || a == "yes") {
		return
	}
	if isDir(rec.LogDir) { // the record shows the session ended, not running
		audit.UpdateEndTime(rec.LogDir, c.stamp())
		audit.RecordEndReason(rec.LogDir, "declined", "declined at the launch warnings")
	}
	c.errOut("")
	c.errOut("Session %s not started.", rec.ID)
	panic(exit(1))
}

// pendingLaunch marks a launch whose record (logDir) is written but whose session has not
// started: until startedLaunch, a die or a terminating signal records its end
// (deviation.AbandonedLaunchEnds), so `sandbox list` does not show it running forever.
func (c *cmdCtx) pendingLaunch(logDir string) {
	if !deviation.Fixed(deviation.AbandonedLaunchEnds) || c.prepass {
		return
	}
	c.pending = logDir
	if c.env.Interrupts == nil {
		return
	}
	ch := make(chan os.Signal, 1)
	stop := c.env.Interrupts(ch)
	done := make(chan struct{})
	c.stopSignals = func() { stop(); close(done) }
	go func() {
		select {
		case sig := <-ch:
			// c belongs to the main goroutine: only the record is written from here
			c.recordNotStarted(logDir, "interrupted by "+sigName(sig)+" before the session started")
			fmt.Fprintf(c.stderr, "\nSession %s not started.\n", filepath.Base(logDir))
			exitf := c.env.Exit
			if exitf == nil {
				exitf = os.Exit
			}
			code := 130
			if s, ok := sig.(syscall.Signal); ok {
				code = 128 + int(s)
			}
			exitf(code)
		case <-done:
		}
	}()
}

// startedLaunch is called once sandboxd has the session (or the launch has recorded its own end):
// it is no longer pending.
func (c *cmdCtx) startedLaunch() {
	c.pending = ""
	if c.stopSignals != nil {
		c.stopSignals()
		c.stopSignals = nil
	}
}

// endPending records a pending launch's end (not-started, with why), unless its record already
// has one (declined, start-failed), and stops watching for signals.
func (c *cmdCtx) endPending(why string) {
	logDir := c.pending
	c.startedLaunch()
	c.recordNotStarted(logDir, why)
}

// recordNotStarted closes logDir's record as not-started, unless it has an end already.
func (c *cmdCtx) recordNotStarted(logDir, why string) {
	if logDir == "" || !isDir(logDir) {
		return
	}
	if jqAlt(logDir+"/session.json", "end_time", "") != "" {
		return
	}
	audit.UpdateEndTime(logDir, c.stamp())
	audit.RecordEndReason(logDir, "not-started", why)
}

func sigName(s os.Signal) string {
	switch s {
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGHUP:
		return "SIGHUP"
	}
	return s.String()
}
