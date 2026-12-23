// Package daemon is sandboxd's lifecycle (design 5.4.3): it admits a session spec, journals and
// creates its resources (a network namespace and a Kata microVM for the agent and for each
// dependency), tears everything down on every end, reaps sessions whose attach lease or
// keep-alive limits expire, and on start reconciles the journal against what exists before it
// accepts new sessions.
//
// Every microVM's network is its own link to the session's gateway namespace (5.8.2): its resolver
// and Envoy are the only things it can reach, under its own allowlist, and the agent reaches its
// dependencies only through the gateway (5.8.6). The broker (5.9) and attaching a terminal come
// next. Keep-alive sessions are not yet restarted after a VM reboot: they are torn
// down like the rest (item 9 needs the broker store key).
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/brokerseal"
	"github.com/samaritanark/agent-sandboxes/go/internal/egressmatch"
	"github.com/samaritanark/agent-sandboxes/go/internal/gateway/gwpolicy"
	"github.com/samaritanark/agent-sandboxes/go/internal/kubeapi"
	"github.com/samaritanark/agent-sandboxes/go/internal/l7"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/auditlog"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/journal"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/limits"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/netsetup"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/runtime"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// Runtime is the microVM runtime (runtime.Runtime in production).
type Runtime interface {
	Create(ctx context.Context, m runtime.MicroVM) error
	Start(ctx context.Context, id string) error
	Destroy(ctx context.Context, id string, grace time.Duration) error
	List(ctx context.Context) ([]string, error)
	// Running reports whether a container's process runs; Restart starts it again after it ended
	// (deps.go).
	Running(ctx context.Context, id string) (bool, error)
	Restart(ctx context.Context, id string) error
	// Exec runs args in id's running microVM as its own process runs (attach.go).
	Exec(ctx context.Context, id, execID string, args []string, tty bool, stdin io.Reader, stdout, stderr io.Writer) (runtime.Process, error)
}

// Namespaces makes network namespaces (netns.Manager in production).
type Namespaces interface {
	Create(ctx context.Context, name string) error
	Delete(ctx context.Context, name string) error
	List(ctx context.Context) ([]string, error)
}

// Network builds a session's network (netsetup in production).
type Network interface {
	Root(ctx context.Context) error // the VM root namespace's rules, once at start
	Up(ctx context.Context, s netsetup.Session) error
	// HostEndpoints replaces the declared host endpoints the root namespace lets through, each
	// only from the uplink of the session that declared it (design 5.2.6).
	HostEndpoints(ctx context.Context, eps []netsetup.HostEndpoint) error
	// DirectIPs replaces the addresses on the agent's allowlist whose connections the session's
	// gateway namespace redirects to the gateway (netsetup.DirectIPsScript; `sandbox allow`).
	DirectIPs(ctx context.Context, gatewayNS string, ips []netip.Addr) error
	// DownUplink deletes uplink n's interfaces, if any are left (netsetup.Down).
	DownUplink(ctx context.Context, n int) error
}

// GatewayRunner runs a session's gateway process in its gateway namespace.
type GatewayRunner interface {
	// Start makes dir afresh with files in it (relative paths: "policy.json", the upstream
	// roots), readable only by the gateway, installs leaves as version 1 (see Renew), starts the
	// gateway, and waits until it serves; it returns the process id.
	// slot is the session's uplink index, unique among live sessions: each gateway runs as its
	// own user, derived from it.
	Start(ctx context.Context, id, gatewayNS, dir string, slot int, files, leaves map[string][]byte) (int, error)
	// User is the uid (and gid) the gateway of uplink slot runs as.
	User(slot int) int
	// Renew installs leaves (by file name: "0.crt", "0.key", ...) as dir/tls/v<version>, readable
	// only by the gateway, then points the symlink dir/tls/live at it with one rename (the
	// gateway's Envoy reloads on it) and removes the older versions.
	Renew(ctx context.Context, id, dir string, slot, version int, leaves map[string][]byte) error
	// Reload replaces the policy.json of the gateway in dir with policy, and has the running
	// gateway reload it (sandbox allow); it returns once the gateway serves the policy's
	// generation.
	Reload(ctx context.Context, id, dir string, slot, generation int, policy []byte) error
	// Stop ends it (pid as Start returned it).
	Stop(ctx context.Context, id string, pid int) error
}

// Broker is the credential store in the VM and the handover of a session's bound values to its
// gateway (design 5.9.2). The store key reaches sandboxd only in memory (D-32), and the values are
// decrypted only by a short-lived helper, never by sandboxd itself.
type Broker interface {
	SetKey(key []byte) error
	// HasKey is whether the host has pushed the store key since sandboxd started.
	HasKey() bool
	Put(ref string, sealed []byte) error
	Delete(ref string) error
	List() ([]string, error)
	// Bindings are the bindings the entries of the second form carry (brokerseal.Peek), by
	// reference: unchecked, for planning a launch.
	Bindings() (map[string]brokerseal.Binding, error)
	// HandOver decrypts uses[i] (link i's bound credentials) and writes them to the gateway's
	// handover socket, refusing a use its entry's sealed binding does not allow.
	HandOver(ctx context.Context, session, socket string, uses [][]Use) error
	// Refresh renews an agent's OAuth login in the store when its access token expires within
	// minValid, and returns the access token's expiry (Unix seconds).
	Refresh(ctx context.Context, ref string, minValid time.Duration) (int64, error)
	// WriteClientCerts decrypts each cluster's client certificate and key (an entry sealed with
	// an mtls binding to that cluster's gateway name, its PEM blocks) into <name>.crt and
	// <name>.key in dir, readable only by uid, then leaves dir readable only by uid.
	WriteClientCerts(ctx context.Context, dir string, uid int, certs map[string]ClientCert) error
	// WriteReadable decrypts each file's reference (files: file name to reference) into its own
	// file in dir, readable only by uid, then leaves dir readable only by uid; an entry not sealed
	// as readable is refused.
	WriteReadable(ctx context.Context, dir string, uid int, files map[string]string) error
}

// Use is one binding of a credential, as the handover helper checks it against the binding the
// host sealed with the value (brokerseal.Binding.Allows).
type Use struct {
	Ref    string   `json:"ref"`
	Hosts  []string `json:"hosts"`
	Inject string   `json:"inject"`
}

// policyBindings are a microVM's bindings as its gateway gets them: no values.
func policyBindings(bs []sessionspec.Binding) []gwpolicy.Binding {
	var out []gwpolicy.Binding
	for _, b := range bs {
		out = append(out, gwpolicy.Binding{Ref: b.Ref, Hosts: b.Hosts, Inject: b.Inject, Placeholder: b.Placeholder, Prefix: b.Prefix,
			RatePerMinute: b.RatePerMinute, Burst: b.Burst, Quota: b.Quota})
	}
	return out
}

// Paths: where a namespace is bound, given its name.
type Paths func(name string) string

// Resource kinds in the journal.
const (
	KindContainer = "container"
	KindNetNS     = "netns"
	KindMasks     = "masks"      // the session's directory of empty mask files and directories
	KindUplink    = "uplink"     // an uplink index (its interfaces, deleted at teardown)
	KindGateway   = "gateway"    // the gateway process (its id in the resource's note)
	KindReadable  = "readable"   // the session's directory of readable secrets, on a tmpfs
	KindKubeCerts = "kube-certs" // tier 3 clusters' client certificates for the gateway, on a tmpfs
	KindView      = "view"       // a workspace view (views.go): its directory, by name
)

// AgentUID is the agent's user in its microVM.
const AgentUID = 1000

// StopGrace is how long a microVM gets between SIGTERM and SIGKILL.
const StopGrace = 10 * time.Second

// Daemon is sandboxd.
type Daemon struct {
	Journal     *journal.Store
	Runtime     Runtime
	NetNS       Namespaces
	Network     Network
	Gateways    GatewayRunner
	TLS         *TLS         // interception (tls.go); nil refuses any session that intercepts
	Mounter     Mounter      // workspace views (views.go); nil mounts each overlay in the microVM
	Broker      Broker       // the broker store and handover; nil refuses any session that binds credentials
	Resolvers   []netip.Addr // the VM's upstream resolvers, for each gateway
	AuditRoot   string       // each session's audit log (auditlog.Root); "" for none
	NetNSPath   Paths
	Budget      limits.Budget
	Expiry      limits.Expiry
	SessionRoot string // sessionspec.SessionStore in production
	// KubeRoot holds each tier 3 session's clusters' client certificates for its gateway; it must
	// be on a tmpfs (/run in production). "" refuses a session with an mtls cluster.
	KubeRoot string
	// ReadableRoot holds each session's readable secrets (--allow-readable); it must be on a tmpfs
	// (/run in production). "" refuses any session with readable secrets.
	ReadableRoot string
	// Free is the space left on the file system with the journal and the audit logs; nil does not
	// watch it. ReserveFile is a file there that holds ReserveBytes for ending sessions on a full
	// disk (disk.go).
	Free        func() (uint64, error)
	ReserveFile string
	Now         func() time.Time
	Log         *log.Logger
	// KernelRelease is the VM's kernel release, for the canary (canary.go); nil reads /proc
	KernelRelease func() string

	mu     sync.Mutex // serializes lifecycle changes
	live   map[string]*limits.Times
	leaves map[string]*sessionLeaves // the live sessions that intercept
	// attached counts each live session's attached terminals (attach.go)
	attached map[string]int
	// ended closes when a live session ends, so that its attaches end with it (attach.go)
	ended     map[string]chan struct{}
	attachSeq int
	// readable names each live session's readable secrets' variables, for the attach wrapper
	readable map[string][]string
	// deps is each live session's dependencies, for restarting one that exits (deps.go)
	deps      map[string][]*dependency
	ready     bool
	offsets   map[string]int64 // how far each session's gateway connection log has been collected
	ending    map[string]*ending
	unclaimed map[string]time.Time // infra credentials of no known session, and when each was first seen

	missedDrops atomic.Bool
	amu         sync.Mutex // guards logs and unlogged, which writers without mu use too
	logs        map[string]*auditlog.File
	unlogged    map[string]string // sessions whose audit log failed or is full, and why
}

// logFile is a session's audit file, opened once: its writers (requests, the collector, the kernel
// log's reader) share one sequence.
func (d *Daemon) logFile(id, file string) (*auditlog.File, error) {
	d.amu.Lock()
	defer d.amu.Unlock()
	if f := d.logs[id+"/"+file]; f != nil {
		return f, nil
	}
	f, err := auditlog.Open(d.AuditRoot, id, file)
	if err != nil {
		return nil, err
	}
	if d.logs == nil {
		d.logs = map[string]*auditlog.File{}
	}
	d.logs[id+"/"+file] = f
	return f, nil
}

// noteAudit marks a session whose audit log failed (err) or is full: Reap ends it, since nothing
// it does from now on may be on record.
func (d *Daemon) noteAudit(id string, f *auditlog.File, err error) {
	why := ""
	if err != nil {
		why = "its audit log could not be written"
		d.logf("session %s: audit: %v", id, err)
	} else if f.Full() {
		why = "its audit log is full"
	}
	if why == "" {
		return
	}
	d.amu.Lock()
	defer d.amu.Unlock()
	if d.unlogged == nil {
		d.unlogged = map[string]string{}
	}
	if d.unlogged[id] == "" {
		d.unlogged[id] = why
	}
}

// auditLost is why session id's audit log no longer records it, or "".
func (d *Daemon) auditLost(id string) string {
	d.amu.Lock()
	defer d.amu.Unlock()
	return d.unlogged[id]
}

// forgetAudit drops what is kept of a session's audit log in memory.
func (d *Daemon) forgetAudit(id string) {
	d.amu.Lock()
	defer d.amu.Unlock()
	delete(d.unlogged, id)
	delete(d.logs, id+"/"+auditlog.Events)
	delete(d.logs, id+"/"+auditlog.Flows)
}

// audit appends one record to a session's audit file. A failure ends the session at the next Reap
// (noteAudit), and leaves a gap in the sequence for the host to see.
func (d *Daemon) audit(id, file, typ string, rec map[string]any) {
	if d.AuditRoot == "" {
		return
	}
	f, err := d.logFile(id, file)
	if err == nil {
		if err = f.Append(typ, rec); err != nil {
			f.Skip()
		}
	}
	d.noteAudit(id, f, err)
}

// specSummary is what the audit log keeps of a spec: names and hosts, never values.
func specSummary(s *sessionspec.Spec) map[string]any {
	var bindings, deps []map[string]any
	for _, b := range s.Bindings {
		bindings = append(bindings, map[string]any{"ref": b.Ref, "hosts": b.Hosts})
	}
	for _, d := range s.Dependencies {
		deps = append(deps, map[string]any{"name": d.Name, "image": d.Image, "port": d.Port})
	}
	rt := s.Runtime
	if rt == "" {
		rt = sessionspec.RuntimeKata
	}
	return map[string]any{"name": s.Name, "agent": s.Agent, "tier": s.Tier, "runtime": rt, "image": s.Image, "keep_alive": s.KeepAlive,
		"bindings": bindings, "dependencies": deps, "allow": s.Egress.Allow, "extra_ports": s.Egress.ExtraPorts}
}

// collect copies a session's new gateway connections into its flow log, and the broker's events
// (injections, refusals, misuse, reflections) into its events. last is the teardown's call: what
// cannot be written then is lost, and leaves a gap.
func (d *Daemon) collect(id string, last bool) {
	if d.AuditRoot == "" {
		return
	}
	if d.offsets == nil {
		d.offsets = map[string]int64{}
	}
	for _, src := range []struct {
		log, key, file string
		parse          func([]byte) (string, map[string]any, bool)
	}{
		{"connections.log", id, auditlog.Flows, auditlog.Flow},
		{"dns.log", id + "/dns", auditlog.Flows, auditlog.DNSRefusal},
		{"broker.log", id + "/broker", auditlog.Events, auditlog.BrokerEvent},
	} {
		f, err := d.logFile(id, src.file)
		if err == nil {
			d.offsets[src.key], err = auditlog.TailWith(filepath.Join(d.SessionRoot, id, "gateway", src.log), d.offsets[src.key], f, src.parse)
			if err != nil && last {
				f.Skip()
			}
		}
		d.noteAudit(id, f, err)
	}
}

// Collect gathers every live session's new connections (sandboxd calls it periodically).
func (d *Daemon) Collect() {
	d.mu.Lock()
	defer d.mu.Unlock()
	missed := d.missedDrops.Swap(false)
	for id := range d.live {
		d.collect(id, false)
		if missed {
			d.audit(id, auditlog.Events, "link_drops_missed", nil)
		}
	}
}

// MissedDrops notes that the kernel overwrote log records before they were read: some link drops,
// of any session, are not on record. The next Collect says so in every live session's log.
func (d *Daemon) MissedDrops() { d.missedDrops.Store(true) }

// RecordDrop records a link drop (a bypass attempt) for a session sandboxd knows.
func (d *Daemon) RecordDrop(session string, rec map[string]any) {
	if _, err := d.Journal.Load(session); err != nil {
		return
	}
	d.audit(session, auditlog.Events, "link_drop", rec)
}

func (d *Daemon) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now().UTC()
}

func (d *Daemon) logf(f string, a ...any) {
	if d.Log != nil {
		d.Log.Printf(f, a...)
	}
}

// ErrNotReady is returned until Reconcile has finished.
var ErrNotReady = errors.New("sandboxd is reconciling its sessions; try again")

func agentNetNS(id string) string   { return "sbx-" + id + "-a" }
func gatewayNetNS(id string) string { return "sbx-" + id + "-g" }

// GatewayNetNS is the network namespace session id's gateway runs in.
func GatewayNetNS(id string) string  { return gatewayNetNS(id) }
func depNetNS(id, dep string) string { return "sbx-" + id + "-d-" + dep }

// depContainer is a dependency's container id: its name, then the session's. The session id comes
// last so that no container id is a prefix of another (runsc resolves an id by prefix and refuses
// an ambiguous one, the agent's included): session ids have no dots and a fixed shape, and
// dependency names come from the catalogue. containerd ids allow single separators.
func depContainer(id, dep string) string { return dep + "." + id }

// holding is the specs of sessions that hold memory now.
func (d *Daemon) holding(except string) ([]*sessionspec.Spec, error) {
	all, err := d.Journal.List()
	if err != nil {
		return nil, err
	}
	var out []*sessionspec.Spec
	for _, s := range all {
		switch s.State {
		case journal.Admitted, journal.Starting, journal.Running, journal.Stopping, journal.Failed:
			if s.ID != except && s.Spec != nil {
				out = append(out, s.Spec)
			}
		}
	}
	return out, nil
}

// Start admits and starts the session in raw (a session spec), returning its ID.
func (d *Daemon) Start(ctx context.Context, raw []byte) (string, error) {
	spec, err := sessionspec.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	if err := spec.Validate(sessionspec.Options{}); err != nil {
		return "", fmt.Errorf("session spec refused: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.ready {
		return "", ErrNotReady
	}
	if d.low(2 * MinFree) {
		return "", errors.New("the sandbox VM's disk is almost full; remove what you no longer need from it first")
	}
	if _, err := d.Journal.Create(spec); err != nil {
		return "", err
	}
	id := spec.ID
	d.forgetAudit(id)
	d.audit(id, auditlog.Events, "session_requested", specSummary(spec))
	holding, err := d.holding(id)
	if why := d.auditLost(id); why != "" {
		err = errors.New(why)
	}
	if err == nil {
		err = d.Budget.Admit(holding, spec)
	}
	if err != nil {
		d.end(ctx, id, "not admitted: "+firstLine(err), true)
		return "", err
	}
	if _, err := d.Journal.Transition(id, journal.Admitted, "memory budget"); err != nil {
		return "", err
	}
	if _, err := d.Journal.Transition(id, journal.Starting, "creating resources"); err != nil {
		return "", err
	}
	if err := d.bringUp(ctx, spec); err != nil {
		d.logf("session %s: start failed: %v", id, err)
		d.end(ctx, id, "start failed: "+firstLine(err), true)
		return "", errors.New(firstLine(err))
	}
	if _, err := d.Journal.Transition(id, journal.Running, "started"); err != nil {
		d.end(ctx, id, "start failed: "+firstLine(err), true)
		return "", err
	}
	if d.live == nil {
		d.live = map[string]*limits.Times{}
		d.leaves = map[string]*sessionLeaves{}
	}
	d.live[id] = &limits.Times{Started: d.now(), KeepAlive: spec.KeepAlive}
	if d.ended == nil {
		d.ended = map[string]chan struct{}{}
	}
	d.ended[id] = make(chan struct{})
	if len(spec.Readable) > 0 {
		if d.readable == nil {
			d.readable = map[string][]string{}
		}
		for _, r := range spec.Readable {
			d.readable[id] = append(d.readable[id], r.EnvVar)
		}
	}
	d.audit(id, auditlog.Events, "session_running", nil)
	d.logf("session %s running", id)
	return id, nil
}

// step journals a resource, creates it, and records it created.
func (d *Daemon) step(id, kind, name string, create func() error) error {
	if err := d.Journal.Intend(id, kind, name); err != nil {
		return err
	}
	if err := create(); err != nil {
		return fmt.Errorf("%s %s: %w", kind, name, err)
	}
	return d.Journal.Mark(id, kind, name, journal.Created, "")
}

// MCPDir is where in a session's directory the CLI writes the agent's MCP configuration, which
// the spec mounts (sessionspec.MCPConfig); it goes with the session.
const MCPDir = "mcp"

// KubeDir is where in a session's directory the CLI writes a tier 3 session's kubeconfig (cli.KubeDir).
const KubeDir = "kube"

// GitDir is where in a session's directory the CLI writes the session's git identity (cli.GitDir).
const GitDir = "git"

// AgentConfigDir and SessionHistoryDir are where in a session's directory the CLI puts the agent's
// re-staged configuration and a tier 1 session's history; both go with the session.
const (
	AgentConfigDir    = "agent-config"
	SessionHistoryDir = "history"
)

func (d *Daemon) maskDir(id string) string { return filepath.Join(d.SessionRoot, id, "masks") }

// mounts turns the spec's mounts into bind mounts, making the empty mask files and directories.
// With a Mounter, each workspace becomes a view (views.go) with its masks and read-only paths
// already in place, so the microVM gets one mount per workspace; without one (the tests that
// predate views), every mount goes to the microVM, workspaces first so the overlays land on top.
func (d *Daemon) mounts(spec *sessionspec.Spec) ([]runtime.Mount, error) {
	ms := append([]sessionspec.Mount(nil), spec.Mounts...)
	sort.SliceStable(ms, func(i, j int) bool {
		return ms[i].Kind == sessionspec.Workspace && ms[j].Kind != sessionspec.Workspace
	})
	views := map[string]string{} // workspace target: its view
	n := 0                       // the next view's number
	var out []runtime.Mount
	for i, m := range ms {
		switch m.Kind {
		case sessionspec.Workspace:
			if d.Mounter == nil {
				out = append(out, runtime.Mount{Source: m.Source, Target: m.Target, ReadOnly: m.ReadOnly})
				continue
			}
			v, err := d.view(spec.ID, n, m.Source)
			n++
			if err != nil {
				return nil, err
			}
			views[m.Target] = v
			out = append(out, runtime.Mount{Source: v, Target: m.Target, ReadOnly: m.ReadOnly})
		case sessionspec.MaskFile, sessionspec.MaskDir, sessionspec.ReadOnly:
			src, cover := m.Source, ""
			if m.Kind != sessionspec.ReadOnly {
				src = filepath.Join(d.maskDir(spec.ID), strconv.Itoa(i))
				cover = src
				var err error
				if m.Kind == sessionspec.MaskFile {
					err = os.WriteFile(src, nil, 0o444)
				} else {
					err = os.Mkdir(src, 0o555)
				}
				if err != nil {
					return nil, err
				}
			}
			// directories go to the microVM, where Kata enforces them; files are covered in the view,
			// which keeps Kata from truncating the copy's file (views.go)
			if v, rel, ok := inView(views, m.Target); ok && !isDirOverlay(m) {
				if err := d.Mounter.Over(v, rel, cover); err != nil && !errors.Is(err, ErrNoTarget) {
					return nil, fmt.Errorf("%s over %s: %w", m.Kind, m.Target, err)
				}
				continue // a path the copy does not have needs no cover
			}
			if v, rel, ok := inView(views, m.Target); ok && m.Kind == sessionspec.ReadOnly {
				var err error
				if src, err = d.dirView(spec.ID, n, v, rel); err != nil && !errors.Is(err, ErrNoTarget) {
					return nil, fmt.Errorf("%s over %s: %w", m.Kind, m.Target, err)
				}
				n++
				if err != nil {
					continue
				}
			}
			out = append(out, runtime.Mount{Source: src, Target: m.Target, ReadOnly: true})
		default:
			out = append(out, runtime.Mount{Source: m.Source, Target: m.Target, ReadOnly: m.ReadOnly})
		}
	}
	return out, nil
}

// isDirOverlay is whether an overlay covers a directory: a directory mask, or a read-only path
// that is a directory in the copy (not a link to one).
func isDirOverlay(m sessionspec.Mount) bool {
	if m.Kind == sessionspec.MaskDir {
		return true
	}
	st, err := os.Lstat(m.Source)
	return m.Kind == sessionspec.ReadOnly && err == nil && st.IsDir()
}

func env(vs []sessionspec.EnvVar) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Name+"="+v.Value)
	}
	return out
}

// bringUp creates the session's namespaces, network, gateway, and microVMs, each journaled first.
// The network and gateway exist before any microVM starts, so no microVM ever runs unfiltered.
func (d *Daemon) bringUp(ctx context.Context, spec *sessionspec.Spec) error {
	id := spec.ID
	if err := d.step(id, KindMasks, "masks", func() error { return os.MkdirAll(d.maskDir(id), 0o700) }); err != nil {
		return err
	}
	mounts, err := d.mounts(spec)
	if err != nil {
		return err
	}
	ns, gns := agentNetNS(id), gatewayNetNS(id)
	all := []string{ns, gns}
	links := []netsetup.Link{{Index: 0, NS: ns, Name: id}}
	for i, dep := range spec.Dependencies {
		n := depNetNS(id, dep.Name)
		all = append(all, n)
		links = append(links, netsetup.Link{Index: i + 1, NS: n, Name: depContainer(id, dep.Name)})
	}
	for _, n := range all {
		if err := d.step(id, KindNetNS, n, func() error { return d.NetNS.Create(ctx, n) }); err != nil {
			return err
		}
	}

	// the gateway's policy: each link's own allowlist, and the agent's way to its dependencies
	agentPorts := append([]int{443}, spec.Egress.ExtraPorts...)
	pol := gwpolicy.Policy{Resolvers: d.Resolvers, Links: []gwpolicy.Link{{Name: "agent", Listen: netsetup.GatewayAddr,
		Ports: agentPorts, Allow: spec.Egress.Allow, BlockDomains: spec.Egress.BlockDomains, Bindings: policyBindings(spec.Bindings),
		DirectPort: sessionspec.GatewayDirectPort}}}
	ports := map[int]bool{}
	blockCIDRs := append([]string(nil), spec.Egress.BlockCIDRs...)
	for _, p := range agentPorts {
		ports[p] = true
	}
	for i, dep := range spec.Dependencies {
		gw, guest := netsetup.LinkAddrs(i + 1)
		dp := append([]int{443}, dep.Egress.ExtraPorts...)
		pol.Links = append(pol.Links, gwpolicy.Link{Name: dep.Name, Listen: gw, Ports: dp,
			Allow: dep.Egress.Allow, BlockDomains: dep.Egress.BlockDomains, Bindings: policyBindings(dep.Bindings)})
		pol.Deps = append(pol.Deps, gwpolicy.Dep{Name: dep.Name, Port: dep.Port, Addr: guest})
		ports[dep.Port] = true
		for _, p := range dp {
			ports[p] = true
		}
		blockCIDRs = append(blockCIDRs, dep.Egress.BlockCIDRs...)
	}
	// interception: each link's names (its L7 rules' hosts, its bindings', and the baseline's), with the leaves
	gwDir := filepath.Join(d.SessionRoot, id, "gateway")
	var baseline []l7.Rule
	if d.TLS != nil && d.TLS.CA != nil {
		baseline = d.TLS.Baseline
	}
	names := [][]string{interceptNames(spec.Egress, spec.Bindings, baseline)}
	rules := [][]l7.Rule{spec.Egress.L7}
	for _, k := range spec.Kube {
		rules[0] = append(append([]l7.Rule(nil), rules[0]...), kubeapi.DenyRules(k.Name)...)
	}
	for _, dep := range spec.Dependencies {
		names = append(names, interceptNames(dep.Egress, dep.Bindings, baseline))
		rules = append(rules, dep.Egress.L7)
	}
	files, leaves := map[string][]byte{}, map[string][]byte{}
	sl, err := d.gatewayTLS(id, gwDir, names, rules, &pol, files, leaves)
	if err != nil {
		return err
	}
	trustMounts, trustEnv, err := d.guestTrust(id)
	if err != nil {
		return err
	}
	var portList []int
	for p := range ports {
		portList = append(portList, p)
	}
	sort.Ints(portList)

	uplink, err := d.freeUplink()
	if err != nil {
		return err
	}
	if err := d.kubeUpstreams(ctx, spec, gwDir, uplink, &pol, files); err != nil {
		return err
	}
	if err := d.step(id, KindUplink, strconv.Itoa(uplink), func() error {
		return d.Network.Up(ctx, netsetup.Session{ID: id, GatewayNS: gns, Links: links, Uplink: uplink,
			Ports: portList, BlockCIDRs: blockCIDRs, Resolvers: d.Resolvers,
			DirectPort: sessionspec.GatewayDirectPort, DirectPorts: agentPorts, DirectIPs: egressmatch.AllowedIPs(spec.Egress.Allow)})
	}); err != nil {
		return err
	}
	if len(spec.Egress.HostEndpoints) > 0 {
		if err := d.syncHostEndpoints(ctx); err != nil {
			return fmt.Errorf("host endpoints: %w", err)
		}
	}
	files["policy.json"], _ = json.Marshal(pol)
	if err := d.Journal.Intend(id, KindGateway, "gateway"); err != nil {
		return err
	}
	pid, err := d.Gateways.Start(ctx, id, gns, gwDir, uplink, files, leaves)
	for _, v := range leaves {
		clear(v) // the leaves' keys
	}
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if sl != nil {
		sl.slot = uplink
		d.leaves[id] = sl
	}
	if err := d.Journal.Mark(id, KindGateway, "gateway", journal.Created, strconv.Itoa(pid)); err != nil {
		return err
	}
	// the bound credentials' values, decrypted by a short-lived helper straight into the gateway
	refs := make([][]Use, len(pol.Links))
	anyBinding := false
	for i, l := range pol.Links {
		for _, b := range l.Bindings {
			refs[i] = append(refs[i], Use{Ref: b.Ref, Hosts: b.Hosts, Inject: b.Inject})
			anyBinding = true
		}
	}
	if anyBinding {
		if d.Broker == nil {
			return errors.New("the session binds credentials, but sandboxd has no broker store")
		}
		if err := d.Broker.HandOver(ctx, id, filepath.Join(gwDir, gwpolicy.HandoverSocket), refs); err != nil {
			return fmt.Errorf("credential handover: %w", err)
		}
	}
	// each microVM's resolver is its own gateway address
	resolvConf := func(n int) (runtime.Mount, error) {
		gw, _ := netsetup.LinkAddrs(n)
		p := filepath.Join(d.maskDir(id), "resolv-"+strconv.Itoa(n)+".conf")
		err := os.WriteFile(p, []byte("nameserver "+gw.String()+"\n"), 0o444)
		return runtime.Mount{Source: p, Target: "/etc/resolv.conf", ReadOnly: true}, err
	}

	for i, dep := range spec.Dependencies {
		cid := depContainer(id, dep.Name)
		rc, err := resolvConf(i + 1)
		if err != nil {
			return err
		}
		args, imageArgs := dep.Command, dep.Args
		if len(args) > 0 {
			args, imageArgs = append(append([]string(nil), args...), dep.Args...), nil // command, then args
		}
		m := runtime.MicroVM{ID: cid, Runtime: spec.Runtime, Image: dep.Image, Args: args, ImageArgs: imageArgs, Env: append(env(dep.Env), trustEnv...),
			UID: uint32(dep.RunAsUser), GID: uint32(dep.RunAsUser), NetNS: d.NetNSPath(depNetNS(id, dep.Name)),
			Mounts: append([]runtime.Mount{rc}, trustMounts...), CPUs: dep.Resources.CPUs, MemoryMiB: dep.Resources.MemoryMiB, Hostname: dep.Name}
		if err := d.step(id, KindContainer, cid, func() error {
			if err := d.Runtime.Create(ctx, m); err != nil {
				return err
			}
			return d.Runtime.Start(ctx, cid)
		}); err != nil {
			return err
		}
		d.audit(id, auditlog.Events, "dependency_up", map[string]any{"name": dep.Name, "image": dep.Image})
		d.trackDependency(id, dep.Name, cid)
	}
	rc, err := resolvConf(0)
	if err != nil {
		return err
	}
	mounts = append(append(mounts, rc), trustMounts...)
	agentEnv := append(env(spec.Env), trustEnv...)
	if len(spec.Readable) > 0 {
		m, e, err := d.readableSecrets(ctx, spec)
		if err != nil {
			return err
		}
		mounts, agentEnv = append(mounts, m), append(agentEnv, e...)
	}
	agent := runtime.MicroVM{ID: id, Runtime: spec.Runtime, Image: spec.Image, Args: spec.Command, Env: agentEnv,
		UID: AgentUID, GID: AgentUID, Mounts: mounts, NetNS: d.NetNSPath(ns),
		CPUs: spec.Resources.CPUs, MemoryMiB: spec.Resources.MemoryMiB, Hostname: "sandbox"}
	return d.step(id, KindContainer, id, func() error {
		if err := d.Runtime.Create(ctx, agent); err != nil {
			return err
		}
		return d.Runtime.Start(ctx, id)
	})
}

// syncHostEndpoints gives the root namespace every live session's declared host endpoints, each
// with the session's uplink.
func (d *Daemon) syncHostEndpoints(ctx context.Context) error {
	all, err := d.Journal.List()
	if err != nil {
		return err
	}
	var eps []netsetup.HostEndpoint
	for _, s := range all {
		if s.Spec == nil || len(s.Spec.Egress.HostEndpoints) == 0 {
			continue
		}
		uplink := -1
		for _, r := range s.Live() {
			if r.Kind == KindUplink {
				uplink, _ = strconv.Atoi(r.Name)
			}
		}
		if uplink < 0 {
			continue
		}
		for _, h := range s.Spec.Egress.HostEndpoints {
			a, err := netip.ParseAddr(h.Address)
			if err != nil {
				continue
			}
			eps = append(eps, netsetup.HostEndpoint{Uplink: uplink, Addr: a, Port: h.Port})
		}
	}
	return d.Network.HostEndpoints(ctx, eps)
}

// freeUplink is the lowest uplink index no live session holds.
func (d *Daemon) freeUplink() (int, error) {
	all, err := d.Journal.List()
	if err != nil {
		return 0, err
	}
	used := map[int]bool{}
	for _, s := range all {
		for _, r := range s.Live() {
			if r.Kind == KindUplink {
				if n, err := strconv.Atoi(r.Name); err == nil {
					used[n] = true
				}
			}
		}
	}
	for n := 0; n < netsetup.MaxUplinks; n++ {
		if !used[n] {
			return n, nil
		}
	}
	return 0, errors.New("no free uplink: too many sessions")
}

// Stop ends a session (operator stop, or the reaper).
func (d *Daemon) Stop(ctx context.Context, id, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.Journal.Load(id)
	if err != nil {
		return err
	}
	if s.State == journal.Terminated {
		return nil
	}
	return d.end(ctx, id, reason, false)
}

// ErrStillRunning: a session's microVM or gateway could not be stopped. The session stays STOPPING
// and holds its memory, and Reap tries again.
var ErrStillRunning = errors.New("could not be stopped, and may still be running; sandboxd keeps trying")

// ending is a teardown that has not finished.
type ending struct {
	reason   string
	failed   bool
	stopped  map[string]bool  // the containers and gateway stopped so far
	stuck    map[string]error // those that could not be
	reported bool             // the audit log has the failure
	next     time.Time        // when Reap tries again
	delay    time.Duration
}

// The wait before Reap tries an unfinished teardown again, which doubles up to the maximum: a
// try can hold sandboxd for as long as a runtime takes to not answer.
const (
	EndRetryMin = 10 * time.Second
	EndRetryMax = 10 * time.Minute
)

// contain stops what runs of a session, its microVMs and then its gateway, and forgets it as live.
// It needs neither the journal nor space on the disk to be writable, so nothing the agent does to
// them keeps it running.
func (d *Daemon) contain(ctx context.Context, id, reason string, failed bool) *ending {
	if ch, ok := d.ended[id]; ok {
		close(ch) // its attaches end now, not when the runtime answers (attach.go)
		delete(d.ended, id)
	}
	delete(d.live, id)
	delete(d.deps, id)
	delete(d.leaves, id)
	delete(d.readable, id)
	w := d.ending[id]
	if w == nil {
		w = &ending{reason: reason, failed: failed, stopped: map[string]bool{}, delay: EndRetryMin}
		if d.ending == nil {
			d.ending = map[string]*ending{}
		}
		d.ending[id] = w
	}
	w.stuck = map[string]error{}
	stop := func(kind, name string, f func() error) {
		if k := kind + " " + name; !w.stopped[k] {
			if err := f(); err != nil {
				w.stuck[k] = err
				d.logf("session %s: teardown-incomplete: %s: %v", id, k, err)
			} else {
				w.stopped[k] = true
			}
		}
	}
	container := func(name string) {
		stop(KindContainer, name, func() error { return d.Runtime.Destroy(ctx, name, StopGrace) })
	}
	gateway := func(name string, pid int) {
		stop(KindGateway, name, func() error { return d.Gateways.Stop(ctx, id, pid) })
	}
	s, err := d.Journal.Load(id)
	if err != nil { // by name, then
		cs, lerr := d.Runtime.List(ctx)
		if lerr != nil {
			w.stuck["containers"] = lerr
		}
		for _, c := range append(cs, id) {
			if c == id || strings.HasSuffix(c, "."+id) {
				container(c)
			}
		}
		gateway(id, 0)
		return w
	}
	for _, r := range s.Live() {
		if r.Kind == KindContainer {
			container(r.Name)
		}
	}
	for _, r := range s.Live() {
		if r.Kind == KindGateway {
			pid, _ := strconv.Atoi(r.Note)
			gateway(r.Name, pid)
		}
	}
	return w
}

// end tears a session down: the microVMs and the gateway first (contain), then namespaces and
// files. A resource that cannot be removed is recorded as teardown-incomplete. failed marks the
// session FAILED first. A teardown that does not finish is an error, and Reap goes on with it.
func (d *Daemon) end(ctx context.Context, id, reason string, failed bool) error {
	w := d.contain(ctx, id, reason, failed)
	err := d.finish(ctx, id, w)
	if err == nil {
		delete(d.ending, id)
		d.forgetAudit(id)
		d.dropInfra()
		return nil
	}
	w.next = d.now().Add(w.delay)
	w.delay = min(2*w.delay, EndRetryMax)
	return err
}

// finish is end after contain.
func (d *Daemon) finish(ctx context.Context, id string, w *ending) error {
	reason := w.reason
	s, err := d.Journal.Load(id)
	if err != nil {
		return err
	}
	if w.failed && s.State != journal.Failed && s.State != journal.Stopping {
		if _, err := d.Journal.Transition(id, journal.Failed, reason); err != nil {
			return err
		}
	}
	if s.State != journal.Stopping {
		if _, err := d.Journal.Transition(id, journal.Stopping, reason); err != nil {
			return err
		}
	}
	if s, err = d.Journal.Load(id); err != nil {
		return err
	}
	order := map[string]int{KindContainer: 0, KindGateway: 1, KindNetNS: 2, KindUplink: 3, KindView: 4, KindReadable: 5, KindKubeCerts: 5, KindMasks: 6}
	live := s.Live()
	sort.SliceStable(live, func(i, j int) bool { return order[live[i].Kind] < order[live[j].Kind] })
	for _, r := range live {
		runs := r.Kind == KindContainer || r.Kind == KindGateway
		if r.State == journal.Incomplete && !runs {
			continue
		}
		var err error
		switch r.Kind {
		case KindContainer, KindGateway:
			err = w.stuck[r.Kind+" "+r.Name] // contain stopped it, or could not
		case KindNetNS:
			err = d.NetNS.Delete(ctx, r.Name)
		case KindReadable:
			err = os.RemoveAll(d.readableDir(id))
		case KindKubeCerts:
			err = os.RemoveAll(d.kubeCertDir(id))
		case KindUplink, KindView, KindMasks:
			if len(w.stuck) > 0 {
				continue // still in use
			}
			switch r.Kind {
			case KindUplink:
				// its interfaces usually went with the gateway namespace, but not if anything holds
				// that open: then they would keep the index from the next session that gets it
				if n, aerr := strconv.Atoi(r.Name); aerr == nil {
					err = d.Network.DownUplink(ctx, n)
				}
			case KindView:
				err = d.dropView(id, r.Name)
			case KindMasks:
				d.collect(id, true) // the last connections, before the gateway's directory goes
				err = os.RemoveAll(d.maskDir(id))
				os.RemoveAll(filepath.Join(d.SessionRoot, id, "gateway"))
				os.RemoveAll(filepath.Join(d.SessionRoot, id, MCPDir))  // the run's generated MCP configuration
				os.RemoveAll(filepath.Join(d.SessionRoot, id, KubeDir)) // and kubeconfig
				os.RemoveAll(filepath.Join(d.SessionRoot, id, GitDir))  // and git identity
				// the re-staged agent configuration (a writable copy) and tier 1 history go with the
				// session (design 5.7 items 3 and 4); history above tier 1 lives elsewhere and stays
				os.RemoveAll(filepath.Join(d.SessionRoot, id, AgentConfigDir))
				os.RemoveAll(filepath.Join(d.SessionRoot, id, SessionHistoryDir))
			}
		default:
			err = fmt.Errorf("unknown resource kind %q", r.Kind)
		}
		to, note := journal.Released, ""
		if err != nil {
			to, note = journal.Incomplete, err.Error()
			if r.State == journal.Incomplete && r.Note == note {
				continue // as at the last try
			}
			if !runs {
				d.logf("session %s: teardown-incomplete: %s %s: %v", id, r.Kind, r.Name, err)
			}
		}
		if err := d.Journal.Mark(id, r.Kind, r.Name, to, note); err != nil {
			return err
		}
	}
	if len(w.stuck) > 0 {
		var what []string
		for k, err := range w.stuck {
			what = append(what, k+": "+firstLine(err))
		}
		sort.Strings(what)
		if !w.reported {
			w.reported = true
			d.audit(id, auditlog.Events, "teardown_incomplete", map[string]any{"end_reason": reason, "resources": what})
		}
		return fmt.Errorf("session %s %w (%s)", id, ErrStillRunning, strings.Join(what, "; "))
	}
	os.Remove(filepath.Join(d.SessionRoot, id)) // only if empty
	delete(d.offsets, id)
	delete(d.offsets, id+"/broker")
	delete(d.offsets, id+"/dns")
	if s.Spec != nil && len(s.Spec.Egress.HostEndpoints) > 0 {
		if err := d.syncHostEndpoints(ctx); err != nil {
			d.logf("session %s: could not withdraw its host endpoints: %v", id, err)
		}
	}
	end := map[string]any{"end_reason": reason}
	if s, err := d.Journal.Load(id); err == nil {
		var incomplete []string
		for _, r := range s.Live() {
			incomplete = append(incomplete, r.Kind+" "+r.Name+": "+r.Note)
		}
		if len(incomplete) > 0 {
			end["teardown_incomplete"] = incomplete
		}
		if s.EndReason != "" {
			end["end_reason"] = s.EndReason
		}
	}
	d.audit(id, auditlog.Events, auditlog.SessionEnd, end)
	_, err = d.Journal.Transition(id, journal.Terminated, "torn down")
	d.logf("session %s ended: %s", id, reason)
	return err
}

// firstLine is an error's first line: runtimes append stack traces that do not belong in an end
// reason (the log keeps the whole error).
func firstLine(err error) string {
	s := strings.TrimSpace(err.Error())
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

// Heartbeat renews a session's attach lease.
func (d *Daemon) Heartbeat(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.live[id]
	if !ok {
		return journal.ErrNotFound
	}
	t.LastHeartbeat = d.now()
	return nil
}

// Reap ends every session whose lease or keep-alive limits have expired or whose audit log no longer
// records it, and goes on with the teardowns that have not finished.
func (d *Daemon) Reap(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.watchDisk(ctx)
	for _, id := range slices.Sorted(maps.Keys(d.ending)) {
		if !d.ending[id].next.After(now) {
			if err := d.end(ctx, id, "", false); err != nil {
				d.logf("session %s: %v", id, err)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(d.live)) {
		ok, why := d.Expiry.Expired(*d.live[id], now)
		if lost := d.auditLost(id); lost != "" {
			ok, why = true, lost
		}
		if ok {
			if err := d.end(ctx, id, why, false); err != nil {
				d.logf("session %s: reaping: %v", id, err)
			}
		}
	}
	d.dropInfra()
	d.renewLeaves(ctx, now)
	d.restartDependencies(ctx, now)
}

// InfraUnclaimed is how long an infra credential (a cluster's, an infra token) stays in the broker
// store for a session that has not started.
const InfraUnclaimed = time.Hour

// dropInfra deletes the infra credentials whose session is over: each launch stores its own
// ("infra.<session>.<name>"), for that session alone. One whose session sandboxd does not know is
// a launch still on its way, or one that stopped before its session started.
func (d *Daemon) dropInfra() {
	if d.Broker == nil {
		return
	}
	refs, err := d.Broker.List()
	if err != nil {
		d.logf("infra credentials: %v", err)
		return
	}
	now, waiting := d.now(), map[string]time.Time{}
	for _, ref := range refs {
		rest, ok := strings.CutPrefix(ref, "infra.")
		if !ok {
			continue
		}
		id, _, _ := strings.Cut(rest, ".")
		if s, err := d.Journal.Load(id); err == nil {
			if s.State != journal.Terminated {
				continue
			}
		} else if first, seen := d.unclaimed[ref]; !seen || now.Sub(first) < InfraUnclaimed {
			if !seen {
				first = now
			}
			waiting[ref] = first
			continue
		}
		if err := d.Broker.Delete(ref); err != nil {
			d.logf("infra credential %s: %v", ref, err)
		}
	}
	d.unclaimed = waiting
}

// Reconcile runs once at start, before any session is accepted: every journaled session that
// has not ended is torn down (sandboxd cannot vouch for one it did not see start), then any
// microVM or namespace of sandboxd's that the journal does not account for is removed.
func (d *Daemon) Reconcile(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.Network.Root(ctx); err != nil {
		return fmt.Errorf("the VM's network rules: %w", err)
	}
	all, err := d.Journal.List()
	if err != nil {
		return fmt.Errorf("reading the journal: %w", err)
	}
	for _, s := range all {
		if s.State != journal.Terminated {
			d.contain(ctx, s.ID, "sandboxd restarted", false)
		}
	}
	d.keepReserve() // nothing runs now that could take the space it gives back
	for _, s := range all {
		if s.State != journal.Terminated {
			if err := d.end(ctx, s.ID, "sandboxd restarted", false); err != nil {
				d.logf("session %s: %v", s.ID, err) // Reap goes on with it
			}
		}
	}
	cs, err := d.Runtime.List(ctx)
	if err != nil {
		return fmt.Errorf("listing microVMs: %w", err)
	}
	for _, c := range cs {
		d.logf("removing orphan microVM %s", c)
		if err := d.Runtime.Destroy(ctx, c, StopGrace); err != nil {
			// one stuck microVM must not keep sandboxd from serving the rest; it is retried at the
			// next start
			d.logf("could not remove orphan microVM %s: %v", c, err)
		}
	}
	nss, err := d.NetNS.List(ctx)
	if err != nil {
		return fmt.Errorf("listing namespaces: %w", err)
	}
	for _, n := range nss {
		d.logf("removing orphan namespace %s", n)
		if err := d.NetNS.Delete(ctx, n); err != nil {
			return fmt.Errorf("orphan namespace %s: %w", n, err)
		}
	}
	d.live = map[string]*limits.Times{}
	d.leaves = map[string]*sessionLeaves{}
	d.dropInfra()
	d.ready = true
	return nil
}

// Summary is one session as List reports it.
type Summary struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	State     journal.State `json:"state"`
	EndReason string        `json:"end_reason,omitempty"`
	Ended     *time.Time    `json:"ended,omitempty"` // when, for a session that has
}

// List reports every journaled session.
func (d *Daemon) List() ([]Summary, error) {
	all, err := d.Journal.List()
	if err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(all))
	for _, s := range all {
		name := ""
		if s.Spec != nil {
			name = s.Spec.Name
		}
		sum := Summary{ID: s.ID, Name: name, State: s.State, EndReason: s.EndReason}
		if s.State.Ended() {
			at := s.Updated
			sum.Ended = &at
		}
		out = append(out, sum)
	}
	return out, nil
}
