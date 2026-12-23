// Command sandbox-vm is the in-VM `sandbox` (design 5.1.6), installed in the appliance image as
// /usr/bin/sandbox; the host binary proxies every v2 subcommand to it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/brokerseal"
	"github.com/samaritanark/agent-sandboxes/go/internal/cli"
	"github.com/samaritanark/agent-sandboxes/go/internal/config"
	"github.com/samaritanark/agent-sandboxes/go/internal/historysync"
	"github.com/samaritanark/agent-sandboxes/go/internal/opstate"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/auditlog"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/daemon"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
	"github.com/samaritanark/agent-sandboxes/go/internal/syncagent"
	"github.com/samaritanark/agent-sandboxes/go/internal/tty"
)

// Set at build time with -ldflags "-X main.version=...".
var version, commit, commitDate, buildDate, treeState string

// currentUser is ${USER:-$(id -un)}.
func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// receiveOperatorState is the VM half of the operator-state push (design 5.1.4): the host binary
// runs it over SSH, with the archive on stdin, before each proxied command. It is not a CLI command,
// so the in-VM CLI's own commands and texts stay as v2 had them.
const receiveOperatorState = "__receive-operator-state"

// syncAgent is the in-VM end of the workspace sync (design 5.6): the host engine runs it over SSH
// for one workspace copy under /var/lib/sandbox/workspaces.
const syncAgent = "__sync-agent"

// importHistoryCmd adds an agent's v2 conversation history (a tar on stdin) to its history in the
// VM (importhistory.go).
const importHistoryCmd = "__import-history"

// vetPrepare and vetFinish are the VM's halves of `sandbox vet --repo` (cli.VetPrepare, VetFinish).
const (
	vetPrepare = "__vet-prepare"
	linkCheck  = "__link-check" // the VM's half of `sandbox link` (cli.LinkCheck)
	vetFinish  = "__vet-finish"
)

// canaryCmd runs the capability probe's canary under a runtime (design 5.2.3 check 3) for the
// host's `sandbox doctor`: one line, what it found, or the error, with status 1.
const canaryCmd = "__canary"

// resumeRepos prints a session's repositories for the host, which syncs them before a resume.
const resumeRepos = "__resume-repos"

// auditSessions and auditRead are the VM half of the audit pull (design 5.1.5, 5.12): the host
// lists sessions and reads each log's records after the last sequence number it holds, and checks
// everything it is given.
const (
	auditSessions = "__audit-sessions"
	auditHeads    = "__audit-heads" // each session with its logs' last sequence numbers
	auditRead     = "__audit-read"
	auditMaxRead  = 8 << 20
)

func main() {
	protectGit(os.Getenv, os.Setenv)
	dropGit(os.Geteuid(), func(p string) bool { _, err := os.Stat(p); return err == nil }, os.Getenv, os.Setenv)
	if len(os.Args) == 2 && os.Args[1] == auditSessions {
		ss, err := auditlog.Sessions(auditlog.Root)
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		for _, s := range ss {
			os.Stdout.WriteString(s + "\n")
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == auditHeads {
		ss, err := auditlog.Sessions(auditlog.Root)
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		for _, s := range ss {
			line := s
			for _, name := range []string{auditlog.Events, auditlog.Flows} { // auditpull.Files' order
				n, err := auditlog.LastSeq(auditlog.Root, s, name)
				if err != nil {
					os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
					os.Exit(1)
				}
				line += " " + strconv.FormatUint(n, 10)
			}
			os.Stdout.WriteString(line + "\n")
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == auditRead {
		after, err := strconv.ParseUint(os.Args[4], 10, 64)
		var b []byte
		if err == nil {
			b, err = auditlog.ReadAfter(auditlog.Root, os.Args[2], os.Args[3], after, auditMaxRead)
		}
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		os.Stdout.Write(b)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == syncAgent {
		ws := filepath.Clean(os.Args[2])
		if !strings.HasPrefix(ws, "/var/lib/sandbox/workspaces/") || strings.Count(ws, "/") != 5 {
			os.Stderr.WriteString("ERROR: not a workspace copy: " + os.Args[2] + "\n")
			os.Exit(1)
		}
		// the copy's fingerprint cache, kept where the session's agent cannot reach (the microVM
		// mounts only the copy); the host's connection script makes the directory for this user
		if err := syncagent.ServeCached(ws, sessionspec.SyncCacheStore+"/"+filepath.Base(ws), os.Stdin, os.Stdout); err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == importHistoryCmd {
		n, err := importHistory(sessionspec.AgentHistoryStore, os.Args[2], os.Args[3], os.Args[4], daemon.AgentUID, os.Stdin)
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		os.Stdout.WriteString(strconv.Itoa(n) + "\n")
		return
	}
	if (len(os.Args) == 2 && (os.Args[1] == historyPutCmd || os.Args[1] == historyGetCmd || os.Args[1] == historyBaseCmd)) ||
		(len(os.Args) >= 2 && len(os.Args) <= 66 && os.Args[1] == historyStateCmd) {
		var err error
		switch os.Args[1] {
		case historyStateCmd:
			err = historyState(sessionspec.AgentHistoryStore, HistoryBaseFile, daemon.AgentUID, os.Args[2:], os.Stdout)
		case historyPutCmd:
			var res historysync.Result
			if res, err = historyPut(sessionspec.AgentHistoryStore, daemon.AgentUID, os.Stdin); err == nil {
				fmt.Fprintf(os.Stdout, "%d %d %d\n", res.Written, res.Deleted, res.Kept)
			}
		case historyGetCmd:
			err = historyGet(sessionspec.AgentHistoryStore, os.Stdin, os.Stdout)
		case historyBaseCmd:
			err = historyBase(HistoryBaseFile, os.Stdin)
		}
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == canaryCmd {
		resp, err := daemon.Call(context.Background(), daemon.Socket, daemon.Request{Op: "canary", ID: os.Args[2]})
		if err == nil && !resp.OK {
			err = errors.New(resp.Error)
		}
		if err != nil {
			os.Stdout.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Stdout.WriteString(resp.Detail + "\n")
		return
	}
	if len(os.Args) == 3 && os.Args[1] == resumeRepos {
		repos, historyRepo, ok := cli.SessionHistoryRepos(os.Args[2], cliEnv())
		if !ok {
			os.Exit(1)
		}
		if repos == nil {
			repos = []string{}
		}
		b, _ := json.Marshal(struct {
			Repos       []string `json:"repos"`
			HistoryRepo string   `json:"history_repo,omitempty"`
		}{repos, historyRepo})
		os.Stdout.Write(append(b, '\n'))
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == linkCheck {
		os.Exit(cli.LinkCheck(os.Args[2:], cliEnv(), os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == vetPrepare {
		os.Exit(cli.VetPrepare(os.Args[2:], cliEnv(), os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == vetFinish {
		os.Exit(cli.VetFinish(os.Args[2:], cliEnv(), os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) >= 2 && os.Args[1] == runBindings {
		os.Exit(printRunBindings(os.Args[2:], cliEnv()))
	}
	if (len(os.Args) == 2 || len(os.Args) == 3) && os.Args[1] == receiveOperatorState {
		dest := os.Getenv("SANDBOX_OPERATOR_DIR")
		if dest == "" {
			dest = OperatorDir
		}
		err := opstate.Receive(os.Stdin, dest)
		if err == nil && len(os.Args) == 3 {
			// the operator's host home, which the proxied command runs with (mirror.go)
			err = mirror("/", filepath.Join(os.Args[2], ".sandbox"), OperatorDir)
		}
		if err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == mirrorPath {
		if err := mirror("/", os.Args[2], os.Args[3]); err != nil {
			os.Stderr.WriteString("ERROR: " + err.Error() + "\n")
			os.Exit(1)
		}
		return
	}
	env := cliEnv()
	env.SecretPresent = func(n string) bool { return broker.present(brokerseal.SecretRef(n)) }
	env.SecretBinding = func(n string) (brokerseal.Binding, bool) { return broker.binding(brokerseal.SecretRef(n)) }
	env.CredentialPresent, env.CredentialBinding = broker.present, broker.binding
	env.Builder = nerdctlBuilder{mapFile: BuiltImages}
	env.Launch = cli.LaunchEnv{Sessions: sandboxd{}, AgentImage: agentImage(BuiltImages, AgentImages), WorkspaceCopy: workspaceCopyOf("/"),
		VMMemoryMiB: vmMemory, WriteMCPConfig: writeMCPConfig(sessionspec.SessionStore), WriteKubeconfig: writeKubeconfig(sessionspec.SessionStore), WriteGitConfig: writeGitConfig(sessionspec.SessionStore),
		RefreshCredential: refreshCredential, PrepareAgentHome: prepareAgentHome(sessionspec.AgentHomeStore, daemon.AgentUID),
		WriteAgentFiles: writeAgentFiles(sessionspec.SessionStore, sessionspec.AgentHistoryStore, daemon.AgentUID)}
	os.Exit(cli.Run(os.Args[1:], env, os.Stdout, os.Stderr))
}

// cliEnv is the in-VM CLI's environment.
func cliEnv() cli.Env {
	logs := os.Getenv("SANDBOX_LOGS_DIR")
	if logs == "" {
		logs = os.Getenv("HOME") + "/.sandbox/logs"
	}
	root, _ := os.Executable()
	_, noColor := os.LookupEnv("NO_COLOR")
	cfg := config.FromOS()
	org := os.Getenv("BLOCKED_DESTINATIONS_CONFIG")
	if org == "" { // the v2 default, relative to the install root
		org = filepath.Join(filepath.Dir(filepath.Dir(root)), "config", "blocked-destinations.yaml")
	}
	return cli.Env{
		Env:                     cfg,
		OrgBlockList:            org,
		Stdin:                   os.Stdin,
		SandboxRoot:             filepath.Dir(filepath.Dir(root)),
		VettingTrustRootDefault: os.Getenv("SANDBOX_VETTING_TRUST_ROOT_DEFAULT"),
		Version:                 cli.VersionInfo{Version: version, Commit: commit, CommitDate: commitDate, BuildDate: buildDate, TreeState: treeState},
		Root:                    root,
		LogsDir:                 logs,
		Runtime:                 "go " + strings.TrimPrefix(runtime.Version(), "go"),
		StdoutTTY:               tty.Is(os.Stdout),
		StdinTTY:                tty.Is(os.Stdin),
		Getenv:                  os.Getenv,
		Interrupts: func(ch chan<- os.Signal) func() {
			signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
			return func() { signal.Stop(ch) }
		},
		User:              currentUser(),
		MaxDeps:           os.Getenv("SANDBOX_MAX_DEPS_PER_SESSION"),
		StderrTTY:         tty.Is(os.Stderr),
		NoColor:           noColor && os.Getenv("NO_COLOR") != "",
		Now:               func() int64 { return time.Now().Unix() },
		SecretsDir:        or(os.Getenv("SANDBOX_SECRETS_DIR"), cfg.Home+"/.sandbox/secrets"),
		AgentHomeOverride: os.Getenv("SANDBOX_AGENT_HOME_OVERRIDE"),
		OpencodeAPIKey:    os.Getenv("OPENCODE_API_KEY"),
		OpencodeBaseURL:   os.Getenv("OPENCODE_BASE_URL"),
		NoLinkCheck:       os.Getenv("SANDBOX_NO_LINK_CHECK") != "",
		IsMacOS:           runtime.GOOS == "darwin",
		LinkOverlaysDir:   os.Getenv("LINK_OVERLAYS_DIR"),
	}
}

// runBindings is the in-VM half of the host's pre-pass before `sandbox run` (owner decision,
// eighth round): it prints, as JSON, the names of the secrets the launch would bind. The host
// checks each against its own command line and profile files before sealing and pushing it.
const runBindings = "__run-bindings"

// maxPrepassMessage bounds the message of a stopped pre-pass (the host reads at most 16 KiB).
const maxPrepassMessage = 8 << 10

// printRunBindings prints the launch's pre-pass (cli.Prepass), or, when run would stop first,
// {"stop":{...}} with run's status and its stderr (cli.PrepassStop), for the host to show.
func printRunBindings(args []string, env cli.Env) int {
	return writeRunBindings(os.Stdout, args, env)
}

func writeRunBindings(w io.Writer, args []string, env cli.Env) int {
	var errb bytes.Buffer
	p, ok, rc := cli.RunPrepassTo(args, env, &errb)
	if !ok {
		msg := errb.String()
		if len(msg) > maxPrepassMessage {
			msg = strings.ToValidUTF8(msg[:maxPrepassMessage], "") + "\n[...]\n"
		}
		b, _ := json.Marshal(struct {
			Stop cli.PrepassStop `json:"stop"`
		}{cli.PrepassStop{Status: rc, Message: msg}})
		w.Write(append(b, '\n'))
		return 0
	}
	if p.Secrets == nil {
		p.Secrets = []string{}
	}
	if p.Repos == nil {
		p.Repos = []string{}
	}
	b, _ := json.Marshal(p)
	w.Write(append(b, '\n'))
	return 0
}

// brokerView is the broker store as sandboxd lists it, read once: the references the host pushed
// and the bindings sealed with them. When sandboxd cannot answer, nothing is present, and run stops
// with v2's message after a warning.
type brokerView struct {
	once     sync.Once
	refs     map[string]bool
	bindings map[string]brokerseal.Binding
}

func (v *brokerView) load() {
	v.once.Do(func() {
		v.refs = map[string]bool{}
		resp, err := daemon.Call(context.Background(), daemon.Socket, daemon.Request{Op: "broker-list"})
		if err == nil && !resp.OK {
			err = errors.New(resp.Error)
		}
		if err != nil {
			os.Stderr.WriteString("WARN: cannot read the credential broker's store from sandboxd: " + err.Error() + "\n")
			return
		}
		for _, r := range resp.Refs {
			v.refs[r] = true
		}
		v.bindings = resp.Bindings
	})
}

func (v *brokerView) present(ref string) bool { v.load(); return v.refs[ref] }

func (v *brokerView) binding(ref string) (brokerseal.Binding, bool) {
	v.load()
	b, ok := v.bindings[ref]
	return b, ok && v.refs[ref]
}

var broker = &brokerView{}

func or(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
