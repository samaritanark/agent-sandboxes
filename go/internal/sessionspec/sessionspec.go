// Package sessionspec is the session spec (design 5.4.2): the one document the unprivileged
// policy CLI hands sandboxd for a session, replacing v2's pod YAML, network policy, Secrets,
// ConfigMap, and Services. It holds everything sandboxd and the gateway need and nothing else,
// and never a credential value: credentials are broker bindings with placeholders.
//
// Decode is strict (unknown fields are refused), and Validate is sandboxd's structural check.
// Several invariants hold by construction: the spec has no field for privileged mode or
// capabilities, and a dependency has no field for mounts, so a spec asking for either does not
// decode.
package sessionspec

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/egressmatch"
	"github.com/samaritanark/agent-sandboxes/go/internal/l7"
)

// Version is the spec version this package reads and writes.
const Version = 1

// The VM's directories that mounts may come from (design 5.6, 5.7).
const (
	WorkspaceStore = "/var/lib/sandbox/workspaces" // the sync's workspace copies, one per repository
	// SyncCacheStore holds the sync agent's fingerprint cache for each copy: never mounted into a
	// microVM, so a session cannot forge it
	SyncCacheStore = "/var/lib/sandbox/sync-cache"
	SessionStore   = "/var/lib/sandbox/sessions" // each session's own files, by session ID
	// AgentHistoryStore holds each agent's history per tier and repository set (design 5.7,
	// D-14): <agent>/tier<N>/<key>, mounted only into sessions of that agent at that tier.
	AgentHistoryStore = "/var/lib/sandbox/agent-history"
	// AgentHomeStore holds the homes of the agents whose login cannot be brokered (OQ-01:
	// Unbrokered): <agent>/tier<N>, the agent's own directory, login included, kept across that
	// agent's sessions at that tier.
	AgentHomeStore = "/var/lib/sandbox/agent-home"
)

// Unbrokered are the agents that keep their own login in an agent home (OQ-01, allowed with a
// warning): GitHub Copilot CLI and xAI Grok, whose OAuth logins v2 also kept in the pod.
var Unbrokered = map[string]bool{"copilot": true, "grok": true}

// AgentHomePath is agent's home at tier.
func AgentHomePath(agent string, tier int) string {
	return path.Join(AgentHomeStore, agent, "tier"+strconv.Itoa(tier))
}

// The runtimes a session's agent and dependencies can run under (owner decision, 2026-11-27).
const (
	RuntimeKata   = "kata"
	RuntimeGVisor = "gvisor"
)

// Tier 3 Kubernetes access (design 5.9.5): the agent's kubeconfig names each cluster's API by a
// gateway name, KubeName(n); the gateway terminates TLS for it, applies the API deny-list, puts in
// the real credential, and connects to Server verified against CA.
const (
	KubeGatewayDomain = "gw.sandbox.internal"
	MaxKube           = 16
)

// KubeName is the gateway name of the session's n-th cluster.
func KubeName(n int) string { return fmt.Sprintf("kube-%d.%s", n, KubeGatewayDomain) }

// KubeCluster is one cluster a tier 3 session reaches. The credential is a binding on Name:
// "bearer" (the real token replaces the kubeconfig's placeholder) or "mtls" (the placeholder is
// checked and removed, and the gateway presents the client certificate).
type KubeCluster struct {
	Name          string `json:"name"`
	Server        string `json:"server"`       // https://host[:port][/path]
	CA            string `json:"ca,omitempty"` // PEM; empty: the system roots
	TLSServerName string `json:"tls_server_name,omitempty"`
}

// Upstream is the cluster's API server as the gateway reaches it: host and port, the path to put in
// front of each request's, and the name its certificate must carry (tls_server_name, else the
// host). The server URL is one CheckKubeServer accepts.
func (k KubeCluster) Upstream() (host string, port int, prefix, serverName string) {
	u, _ := url.Parse(k.Server)
	host, port = u.Hostname(), 443
	if p, err := strconv.Atoi(u.Port()); err == nil {
		port = p
	}
	prefix = strings.TrimRight(u.EscapedPath(), "/")
	serverName = host
	if k.TLSServerName != "" {
		serverName = k.TLSServerName
	}
	return host, port, prefix, serverName
}

// DefaultMaxDependencies is v2's SANDBOX_MAX_DEPS_PER_SESSION default (design 5.5.3).
const DefaultMaxDependencies = 6

// Spec is one session.
type Spec struct {
	Version      int               `json:"version"`
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Agent        string            `json:"agent"`
	Tier         int               `json:"tier"`
	Runtime      string            `json:"runtime,omitempty"` // RuntimeKata (the default when empty) or RuntimeGVisor
	Image        string            `json:"image"`             // pinned by digest
	Command      []string          `json:"command"`
	Resources    Resources         `json:"resources"`
	Mounts       []Mount           `json:"mounts"`
	Env          []EnvVar          `json:"env"`
	Egress       Egress            `json:"egress"`
	Bindings     []Binding         `json:"bindings"`
	Readable     []Readable        `json:"readable,omitempty"`
	Dependencies []Dependency      `json:"dependencies,omitempty"`
	Kube         []KubeCluster     `json:"kube,omitempty"` // tier 3's clusters (design 5.9.5)
	KeepAlive    bool              `json:"keep_alive"`
	Audit        map[string]string `json:"audit,omitempty"`
}

// Resources are a microVM's limits (design 5.5.3); memory is fixed at creation.
type Resources struct {
	CPUs         float64 `json:"cpus"`
	MemoryMiB    int     `json:"memory_mib"`
	EphemeralGiB int     `json:"ephemeral_gib"`
}

// MountKind is what a mount is.
type MountKind string

const (
	Workspace   MountKind = "workspace"    // a workspace copy
	ReadOnly    MountKind = "readonly"     // a read-only overlay of a path in a workspace copy (exec vectors)
	MaskFile    MountKind = "mask-file"    // an empty file over a path (sandboxd makes it)
	MaskDir     MountKind = "mask-dir"     // an empty directory over a path (sandboxd makes it)
	History     MountKind = "history"      // the agent's history store
	AgentConfig MountKind = "agent-config" // re-staged agent configuration (design 5.7)
	CABundle    MountKind = "ca-bundle"
	MCPConfig   MountKind = "mcp-config"
	Kubeconfig  MountKind = "kubeconfig" // generated, placeholders only
	AgentHome   MountKind = "agent-home" // an unbrokered agent's own home (AgentHomeStore)
)

// Mount is one mount into the session's microVM. Source is a VM path (empty for masks); Target is
// the path in the guest.
type Mount struct {
	Kind     MountKind `json:"kind"`
	Source   string    `json:"source,omitempty"`
	Target   string    `json:"target"`
	ReadOnly bool      `json:"read_only,omitempty"`
}

// EnvVar is one environment variable. A variable that carries a credential holds its binding's
// placeholder (Binding.EnvVar names it).
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Egress is the session's network policy (design 5.8): the allowlist after apex expansion,
// the merged block lists, L7 rules, and the declared host endpoints and extra ports.
type Egress struct {
	Allow         []string       `json:"allow"`
	BlockDomains  []string       `json:"block_domains,omitempty"`
	BlockCIDRs    []string       `json:"block_cidrs,omitempty"`
	L7            []L7Rule       `json:"l7,omitempty"`
	HostEndpoints []HostEndpoint `json:"host_endpoints,omitempty"`
	ExtraPorts    []int          `json:"extra_ports,omitempty"`
}

// L7Rule limits the requests to a destination (design 5.8.5, the l7 package), deny first.
type L7Rule = l7.Rule

// HostEndpoint is a declared Tier 3 host or VPN endpoint (design 5.2.6).
type HostEndpoint struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// Binding is a brokered credential (credential-brokering design): the broker attaches the value
// named by Ref to requests for Hosts that present Placeholder. Never the value itself.
type Binding struct {
	Ref         string   `json:"ref"`
	Hosts       []string `json:"hosts"`
	Inject      string   `json:"inject"` // "bearer", "header:<name>", "query:<name>", "basic"
	Placeholder string   `json:"placeholder"`
	EnvVar      string   `json:"env_var,omitempty"` // the variable that carries the placeholder, if any
	// Prefix comes before the placeholder in the credential the guest presents (a client that
	// checks a token's shape: "at-", or a JWT's header and payload); the broker replaces the whole
	// prefixed placeholder.
	Prefix string `json:"prefix,omitempty"`
	// Limits on the credential's use, enforced by the broker per credential (all bindings of one
	// Ref must state the same): requests a minute and burst (0: the broker's defaults), and a
	// quota of requests for the session's life (0: none).
	RatePerMinute int `json:"rate_per_minute,omitempty"`
	Burst         int `json:"burst,omitempty"`
	Quota         int `json:"quota,omitempty"`
}

// ReadableDir is where the agent's microVM finds its readable secrets' files.
const ReadableDir = "/run/sandbox/secrets"

// MaxReadable bounds a session's readable secrets.
const MaxReadable = 16

// MaxLimit bounds a binding's limits (broker.MaxLimit).
const MaxLimit = 1_000_000

// Readable is a secret the operator explicitly allowed the agent to read (--allow-readable). The
// value is never in the spec, and never passes through sandboxd or containerd (owner decision,
// eighth round): sandboxd's short-lived helper writes it from the broker store to a file on a
// tmpfs, mounted read-only into the agent's microVM at ReadableDir/EnvVar; the agent's
// environment has EnvVar_FILE naming the file, and an attached command is wrapped in a shell that
// exports EnvVar from it (an image without a shell gets the file only).
type Readable struct {
	Ref    string `json:"ref"`
	EnvVar string `json:"env_var"`
}

// Dependency is a dependency microVM (design 5.5.3), built additive-from-empty: it has no mounts
// (there is no field for them), its own egress and bindings, and a non-root user.
type Dependency struct {
	Name      string    `json:"name"`
	Image     string    `json:"image"`
	Command   []string  `json:"command,omitempty"` // replaces the image's entrypoint and command
	Args      []string  `json:"args,omitempty"`    // replace the image's command (Kubernetes' args)
	Port      int       `json:"port"`
	RunAsUser int       `json:"run_as_user"`
	Env       []EnvVar  `json:"env,omitempty"`
	Egress    Egress    `json:"egress"`
	Bindings  []Binding `json:"bindings,omitempty"`
	Resources Resources `json:"resources"`
}

// Decode reads one spec strictly: unknown fields, trailing data, and a different version are
// refused. It does not validate; call Validate.
func Decode(r io.Reader) (*Spec, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("session spec: %w", err)
	}
	if dec.More() {
		return nil, errors.New("session spec: trailing data")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("session spec: trailing data")
	}
	if s.Version != Version {
		return nil, fmt.Errorf("session spec: version %d, want %d", s.Version, Version)
	}
	return &s, nil
}

// Encode writes the spec as JSON.
func (s *Spec) Encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

var (
	idRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)
	envNameRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	imageRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$`)
	placeholderRE = regexp.MustCompile(`^sbxph_[A-Za-z0-9_-]{43}$`)
	refRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	workspaceRE   = regexp.MustCompile(`^` + WorkspaceStore + `/[0-9a-f]{16}(/.*)?$`)
	labelRE       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// PlaceholderPattern is the form of a broker placeholder: "sbxph_" and 32 random bytes in
// unpadded base64url. It names nothing and is worthless off the session's broker.
const PlaceholderPattern = `^sbxph_[A-Za-z0-9_-]{43}$`

// IsPlaceholder reports whether v is a broker placeholder.
func IsPlaceholder(v string) bool { return placeholderRE.MatchString(v) }

// credentialPrefixes are well-known credential formats; an env value that starts with one is a
// credential in plain sight, whatever its name.
var credentialPrefixes = []string{
	"sk-", "sk_live_", "rk_live_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
	"xoxb-", "xoxp-", "xoxa-", "xoxs-", "AKIA", "ASIA", "AIza", "ya29.", "npm_", "pypi-",
	"-----BEGIN", "eyJ", // a PEM block, a JWT
}

// LooksLikeCredential reports whether v has a well-known credential format.
func LooksLikeCredential(v string) bool {
	for _, p := range credentialPrefixes {
		if strings.HasPrefix(v, p) && len(v) >= len(p)+12 {
			return true
		}
	}
	return false
}

// Options tune Validate.
type Options struct {
	MaxDependencies int // 0 means DefaultMaxDependencies
}

// Validate is sandboxd's structural check (design 5.4.2): it refuses what no valid session can
// ask for, whatever the policy layer decided. It returns every problem it finds.
func (s *Spec) Validate(o Options) error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if s.Version != Version {
		bad("version %d, want %d", s.Version, Version)
	}
	if !idRE.MatchString(s.ID) {
		bad("invalid session id %q", s.ID)
	}
	if !idRE.MatchString(s.Name) {
		bad("invalid session name %q", s.Name)
	}
	if !labelRE.MatchString(s.Agent) {
		bad("invalid agent %q", s.Agent)
	}
	if s.Tier < 1 || s.Tier > 3 {
		bad("invalid tier %d", s.Tier)
	}
	if s.Runtime != "" && s.Runtime != RuntimeKata && s.Runtime != RuntimeGVisor {
		bad("invalid runtime %q", s.Runtime)
	}
	if !imageRE.MatchString(s.Image) {
		bad("image %q is not pinned by digest", s.Image)
	}
	checkCommand(s.Command, "command", bad)
	checkResources(s.Resources, "resources", bad)
	checkMounts(s, bad)
	checkKube(s, bad)
	bound := checkBindings(s.Bindings, "bindings", bad)
	checkBindingReach(s.Bindings, s.Egress, "bindings", bad)
	checkEnv(s.Env, bound, "env", bad)
	readable := map[string]bool{}
	for _, r := range s.Readable {
		if !refRE.MatchString(r.Ref) || !envNameRE.MatchString(r.EnvVar) {
			bad("readable secret %q: invalid reference or variable", r.Ref)
		}
		file := r.EnvVar + "_FILE"
		for _, v := range []string{r.EnvVar, file} {
			if readable[v] || bound[v] != "" || hasEnv(s.Env, v) {
				bad("readable secret %q: variable %s is set twice", r.Ref, v)
			}
			readable[v] = true
		}
	}
	if len(s.Readable) > MaxReadable {
		bad("readable: %d secrets, more than %d", len(s.Readable), MaxReadable)
	}
	checkEgress(s.Egress, "egress", true, bad)
	max := o.MaxDependencies
	if max == 0 {
		max = DefaultMaxDependencies
	}
	if len(s.Dependencies) > max {
		bad("%d dependencies, more than the limit of %d", len(s.Dependencies), max)
	}
	names := map[string]bool{}
	// the agent reaches each dependency on its own port of the gateway's address (5.8.6), so the
	// ports must not collide with each other or with the gateway's own
	usedPorts := map[int]string{53: "DNS", 443: "egress", GatewayDirectPort: "the gateway (allowed IP addresses)"}
	for _, p := range s.Egress.ExtraPorts {
		if p == GatewayDirectPort {
			bad("egress: extra port %d is the gateway's own", p)
		}
		usedPorts[p] = "a declared egress port"
	}
	for i, d := range s.Dependencies {
		if other, ok := usedPorts[d.Port]; ok && d.Port > 0 {
			bad("dependency %d (%s): port %d is already used by %s", i, d.Name, d.Port, other)
		} else if d.Port > 0 {
			usedPorts[d.Port] = "dependency " + d.Name
		}
		w := fmt.Sprintf("dependency %d (%s)", i, d.Name)
		if !labelRE.MatchString(d.Name) || names[d.Name] {
			bad("%s: invalid or repeated name", w)
		}
		names[d.Name] = true
		if !imageRE.MatchString(d.Image) {
			bad("%s: image %q is not pinned by digest", w, d.Image)
		}
		if d.Port < 1 || d.Port > 65535 {
			bad("%s: invalid port %d", w, d.Port)
		}
		if d.RunAsUser <= 0 {
			bad("%s: must run as a non-root user", w)
		}
		checkCommand(d.Command, w+" command", bad)
		checkCommand(d.Args, w+" args", bad)
		checkResources(d.Resources, w+" resources", bad)
		dbound := checkBindings(d.Bindings, w+" bindings", bad)
		checkBindingReach(d.Bindings, d.Egress, w+" bindings", bad)
		checkEnv(d.Env, dbound, w+" env", bad)
		checkEgress(d.Egress, w+" egress", false, bad)
	}
	for k, v := range s.Audit {
		if !envNameRE.MatchString(k) || len(v) > 4096 || LooksLikeCredential(v) {
			bad("invalid audit entry %q", k)
		}
	}
	return errors.Join(errs...)
}

func hasEnv(env []EnvVar, name string) bool {
	for _, e := range env {
		if e.Name == name {
			return true
		}
	}
	return false
}

func checkCommand(c []string, what string, bad func(string, ...any)) {
	for _, a := range c {
		if strings.ContainsRune(a, 0) {
			bad("%s: an argument holds a NUL", what)
		}
	}
}

func checkResources(r Resources, what string, bad func(string, ...any)) {
	if !(r.CPUs > 0 && r.CPUs <= 64) {
		bad("%s: invalid CPUs %v", what, r.CPUs)
	}
	if r.MemoryMiB < 256 || r.MemoryMiB > 1<<20 {
		bad("%s: invalid memory %d MiB", what, r.MemoryMiB)
	}
	if r.EphemeralGiB < 0 || r.EphemeralGiB > 1024 {
		bad("%s: invalid ephemeral storage %d GiB", what, r.EphemeralGiB)
	}
}

// cleanAbs reports whether p is a clean absolute path.
func cleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p && !strings.ContainsAny(p, "\x00\n")
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

func checkMounts(s *Spec, bad func(string, ...any)) {
	sessionDir := path.Join(SessionStore, s.ID)
	var workspaces []string
	for _, m := range s.Mounts {
		if m.Kind == Workspace && cleanAbs(m.Target) {
			workspaces = append(workspaces, m.Target)
		}
	}
	inWorkspace := func(t string) bool {
		for _, w := range workspaces {
			if under(t, w) && t != w {
				return true
			}
		}
		return false
	}
	targets := map[string]bool{}
	for i, m := range s.Mounts {
		w := fmt.Sprintf("mount %d (%s %s)", i, m.Kind, m.Target)
		if !cleanAbs(m.Target) || m.Target == "/" {
			bad("%s: target must be a clean absolute path below /", w)
			continue
		}
		for _, sys := range []string{"/proc", "/sys", "/dev", "/run/sandbox"} {
			if under(m.Target, sys) {
				bad("%s: target is a system path", w)
			}
		}
		if targets[m.Target] {
			bad("%s: target mounted twice", w)
		}
		targets[m.Target] = true
		switch m.Kind {
		case Workspace:
			if !workspaceRE.MatchString(m.Source) || !cleanAbs(m.Source) {
				bad("%s: source must be a workspace copy under %s", w, WorkspaceStore)
			}
		case ReadOnly:
			if !workspaceRE.MatchString(m.Source) || !cleanAbs(m.Source) {
				bad("%s: source must be in a workspace copy", w)
			}
			if !m.ReadOnly {
				bad("%s: must be read-only", w)
			}
			if !inWorkspace(m.Target) {
				bad("%s: target must be inside a workspace mount", w)
			}
		case MaskFile, MaskDir:
			if m.Source != "" {
				bad("%s: a mask has no source", w)
			}
			if !inWorkspace(m.Target) {
				bad("%s: target must be inside a workspace mount", w)
			}
		case History:
			// tier 1: the session's own (destroyed with it); above: this agent's at this tier
			own := cleanAbs(m.Source) && under(m.Source, sessionDir) && m.Source != sessionDir
			if !own && (s.Tier < 2 || m.Source != HistoryPath(s.Agent, s.Tier, path.Base(m.Source)) || !historyKeyRE.MatchString(path.Base(m.Source))) {
				bad("%s: source must be this session's history: in %s, or at tier 2 and 3 %s", w, sessionDir, HistoryPath(s.Agent, s.Tier, "<key>"))
			}
		case AgentHome:
			if !Unbrokered[s.Agent] || m.Source != AgentHomePath(s.Agent, s.Tier) || m.ReadOnly {
				bad("%s: an agent home is only for %s, writable, at %s", w, "copilot and grok", AgentHomePath(s.Agent, s.Tier))
			}
		case AgentConfig, CABundle, MCPConfig, Kubeconfig:
			if !cleanAbs(m.Source) || !under(m.Source, sessionDir) || m.Source == sessionDir {
				bad("%s: source must be in this session's directory %s", w, sessionDir)
			}
			if (m.Kind == CABundle || m.Kind == Kubeconfig) && !m.ReadOnly {
				bad("%s: must be read-only", w)
			}
		default:
			bad("%s: unknown mount kind", w)
		}
	}
}

var injectRE = regexp.MustCompile(`^(bearer|basic|mtls|header:[A-Za-z0-9-]{1,64}|query:[A-Za-z0-9_.-]{1,64})$`)

// checkKube checks tier 3's clusters: each at its gateway name, an https server that is not a
// loopback address, a CA that parses, the name on the allowlist, and exactly one binding for it,
// bearer or mtls.
func checkKube(s *Spec, bad func(string, ...any)) {
	if len(s.Kube) == 0 {
		return
	}
	if s.Tier != 3 {
		bad("kube: clusters are for tier 3 only")
	}
	if len(s.Kube) > MaxKube {
		bad("kube: at most %d clusters", MaxKube)
	}
	for i, k := range s.Kube {
		w := fmt.Sprintf("kube %d", i)
		if k.Name != KubeName(i) {
			bad("%s: name must be %s", w, KubeName(i))
		}
		if err := CheckKubeServer(k.Server); err != nil {
			bad("%s: %v", w, err)
		}
		if k.CA != "" {
			if p := x509.NewCertPool(); !p.AppendCertsFromPEM([]byte(k.CA)) {
				bad("%s: the CA is not PEM certificates", w)
			}
		}
		if k.TLSServerName != "" && !validHost(strings.ToLower(k.TLSServerName)) {
			if _, err := netip.ParseAddr(k.TLSServerName); err != nil {
				bad("%s: invalid tls_server_name", w)
			}
		}
		if !slices.Contains(s.Egress.Allow, k.Name) {
			bad("%s: %s must be on the allowlist", w, k.Name)
		}
		n := 0
		for _, b := range s.Bindings {
			if slices.Contains(b.Hosts, k.Name) {
				n++
				if len(b.Hosts) != 1 || (b.Inject != "bearer" && b.Inject != "mtls") {
					bad("%s: its binding must be bearer or mtls, for %s alone", w, k.Name)
				}
			}
		}
		if n != 1 {
			bad("%s: needs exactly one binding (has %d)", w, n)
		}
	}
	for _, b := range s.Bindings {
		if b.Inject == "mtls" && (len(b.Hosts) != 1 || !strings.HasSuffix(b.Hosts[0], "."+KubeGatewayDomain)) {
			bad("binding %s: mtls is for a cluster's gateway name only", b.Ref)
		}
	}
}

// CheckKubeServer checks a cluster's API server URL: https, a host (a name or an address, not
// loopback), an optional port, an optional path, and nothing else.
func CheckKubeServer(server string) error {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("server %q must be https://host[:port][/path]", server)
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		if a.IsLoopback() || a.IsUnspecified() {
			return fmt.Errorf("server %q is a loopback address", server)
		}
	} else if !validHost(strings.ToLower(h)) || strings.EqualFold(h, "localhost") {
		return fmt.Errorf("server %q has an invalid host", server)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("server %q has an invalid port", server)
		}
	}
	if !pathRE.MatchString(u.EscapedPath()) {
		return fmt.Errorf("server %q has an invalid path", server)
	}
	return nil
}

var pathRE = regexp.MustCompile(`^(/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)*$`)

// l7Reachable reports whether an L7 rule's host is one the egress allowlist allows: an exact name
// as the gateway decides it, a wildcard only when the allowlist has that wildcard itself.
func l7Reachable(host string, e Egress) bool {
	h := egressmatch.Normalize(host)
	if strings.HasPrefix(h, "*.") {
		for _, a := range e.Allow {
			if egressmatch.Normalize(a) == h {
				return true
			}
		}
		return false
	}
	return egressmatch.Decide(h, e.Allow, e.BlockDomains)
}

// L7Reachable reports whether an L7 rule for host (an exact name or "*.x") is one Validate accepts
// against egress e.
func L7Reachable(host string, e Egress) bool {
	h := strings.TrimPrefix(host, "*.")
	return !strings.Contains(h, "*") && validHost(h) && l7Reachable(host, e)
}

// Reachable reports whether egress e lets a binding reach exact host h (the check Validate makes).
func Reachable(h string, e Egress) bool { return validHost(h) && l7Reachable(h, e) }

// checkBindingReach refuses a binding whose destination the egress allowlist does not allow: the
// gateway intercepts every binding destination, and could not reach it.
func checkBindingReach(bs []Binding, e Egress, what string, bad func(string, ...any)) {
	for _, b := range bs {
		for _, h := range b.Hosts {
			if _, ip := egressmatch.IPEntry(h); ip {
				// an address is reached through the direct listener, which never intercepts
				bad("%s (%s): destination %q is an IP address, which cannot carry a brokered credential", what, b.Ref, h)
			} else if validHost(h) && !strings.Contains(h, "*") && !l7Reachable(h, e) {
				bad("%s (%s): destination %q is not on the allowlist", what, b.Ref, h)
			}
		}
	}
}

// checkBindings returns the env variables that carry a placeholder, with the placeholder each
// must hold.
func checkBindings(bs []Binding, what string, bad func(string, ...any)) map[string]string {
	vars := map[string]string{}
	seen := map[string]bool{}
	limits := map[string][3]int{}
	for i, b := range bs {
		w := fmt.Sprintf("%s %d (%s)", what, i, b.Ref)
		l := [3]int{b.RatePerMinute, b.Burst, b.Quota}
		for _, v := range l {
			if v < 0 || v > MaxLimit {
				bad("%s: a limit must be between 0 and %d", w, MaxLimit)
			}
		}
		if prev, ok := limits[b.Ref]; ok && prev != l {
			bad("%s: every binding of a credential must state the same limits", w)
		}
		limits[b.Ref] = l
		if !refRE.MatchString(b.Ref) {
			bad("%s: invalid credential reference", w)
		}
		if len(b.Hosts) == 0 {
			bad("%s: a binding must name its destinations", w)
		}
		for _, h := range b.Hosts {
			if strings.Contains(h, "*") || !validHost(h) {
				bad("%s: destination %q must be one exact host (no wildcards)", w, h)
			}
		}
		if !injectRE.MatchString(b.Inject) {
			bad("%s: invalid injection %q", w, b.Inject)
		}
		if !IsPlaceholder(b.Placeholder) {
			bad("%s: invalid placeholder", w)
		}
		if !prefixRE.MatchString(b.Prefix) || len(b.Prefix) > 2048 || (b.Prefix != "" && b.Inject != "bearer") {
			bad("%s: invalid placeholder prefix (bearer only, at most %d of [A-Za-z0-9._-])", w, MaxPrefix)
		}
		if seen[b.Placeholder] {
			bad("%s: placeholder reused", w)
		}
		seen[b.Placeholder] = true
		if b.EnvVar != "" {
			if !envNameRE.MatchString(b.EnvVar) || vars[b.EnvVar] != "" {
				bad("%s: invalid or repeated variable %q", w, b.EnvVar)
			}
			vars[b.EnvVar] = b.Prefix + b.Placeholder
		}
	}
	return vars
}

func checkEnv(env []EnvVar, bound map[string]string, what string, bad func(string, ...any)) {
	seen := map[string]bool{}
	for _, e := range env {
		if !envNameRE.MatchString(e.Name) || seen[e.Name] {
			bad("%s: invalid or repeated variable %q", what, e.Name)
			continue
		}
		seen[e.Name] = true
		if strings.ContainsRune(e.Value, 0) || len(e.Value) > 32768 {
			bad("%s: %s: invalid value", what, e.Name)
		}
		if ph, ok := bound[e.Name]; ok && e.Value != ph {
			bad("%s: %s carries a credential and must hold its binding's placeholder", what, e.Name)
		}
		if LooksLikeCredential(e.Value) {
			bad("%s: %s holds what looks like a credential value", what, e.Name)
		}
	}
	for v := range bound {
		if !seen[v] {
			bad("%s: binding variable %s is not set", what, v)
		}
	}
}

// validBlockPattern is one of egressmatch.Blocked's forms: "*.x", "*suffix", "prefix.*", or a name.
func validBlockPattern(p string) bool {
	if p != egressmatch.Normalize(p) || strings.ContainsAny(p, " \t\x00") {
		return false
	}
	switch {
	case strings.HasPrefix(p, "*."):
		return validHost(p[2:])
	case strings.HasPrefix(p, "*"):
		return len(p) > 1 && !strings.Contains(p[1:], "*")
	case strings.HasSuffix(p, ".*"):
		return len(p) > 2 && !strings.Contains(p[:len(p)-2], "*")
	}
	return validHost(p)
}

// validHost is a DNS name (letters, digits, hyphens, dots; no trailing dot), lower case.
func validHost(h string) bool {
	if len(h) == 0 || len(h) > 253 || h != strings.ToLower(h) {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// GatewayDirectPort is where, on the agent link's gateway address, the gateway takes the agent's
// connections to allowlisted IP addresses: sandboxd's nftables redirect them there, and Envoy
// forwards each to the address it was made to (design 5.8.4). No egress or dependency port may be
// this one.
const GatewayDirectPort = 15001

// gatewayNets are the session network's own addresses (netsetup: the links' 10.200.0.0/16 and the
// uplinks' 10.201.0.0/16), which no allowlist entry may name.
var gatewayNets = netip.MustParsePrefix("10.200.0.0/15")

// checkIPEntry checks an allowlist entry that is an IP address: an IPv4 unicast address outside the
// session network and outside every blocked CIDR, on the agent's allowlist only (only the agent's
// link has the gateway's direct listener).
func checkIPEntry(e Egress, entry string, a netip.Addr, what string, agent bool, bad func(string, ...any)) {
	switch {
	case !a.Is4():
		bad("%s: allowlist entry %q: only IPv4 addresses can be allowed", what, entry)
		return
	case entry != a.String():
		bad("%s: allowlist entry %q: write the address as %s", what, entry, a)
	case !agent:
		bad("%s: allowlist entry %q: an IP address can be allowed for the agent only", what, entry)
	case a.IsLoopback(), a.IsUnspecified(), a.IsMulticast(), a.IsLinkLocalUnicast(),
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}), gatewayNets.Contains(a):
		bad("%s: allowlist entry %q is not an address a session may reach", what, entry)
	}
	for _, c := range e.BlockCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			bad("%s: allowlist entry %q is inside the blocked CIDR %s", what, entry, c)
		}
	}
}

func checkEgress(e Egress, what string, agent bool, bad func(string, ...any)) {
	for _, a := range e.Allow {
		if ip, err := netip.ParseAddr(a); err == nil {
			checkIPEntry(e, a, ip, what, agent, bad)
			continue
		}
		h := strings.TrimPrefix(strings.TrimPrefix(a, "**."), "*.")
		labels := strings.Split(h, ".")
		// a name whose last label is all digits reads as an IPv4 address to some resolvers
		// (010.0.0.1, 1.2.3): it is neither a name nor an address the gateway can treat as one
		if !validHost(h) || strings.Contains(h, "*") || !strings.Contains(h, ".") ||
			strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			bad("%s: invalid allowlist entry %q", what, a)
		}
	}
	for _, d := range e.BlockDomains {
		if !validBlockPattern(d) {
			bad("%s: invalid blocked domain %q", what, d)
		}
	}
	for _, c := range e.BlockCIDRs {
		if _, err := netip.ParsePrefix(c); err != nil {
			bad("%s: invalid blocked CIDR %q", what, c)
		}
	}
	for _, r := range e.L7 {
		// a rule's host is intercepted, and a leaf certificate covers an exact name or one label
		// under a wildcard, so "**." cannot carry rules; the host must be one the allowlist allows
		h := strings.TrimPrefix(r.Host, "*.")
		if r.Host != l7.AnyHost && (!validHost(h) || strings.Contains(h, "*")) {
			bad("%s: invalid L7 host %q (an exact name or *.domain)", what, r.Host)
		} else if r.Host != l7.AnyHost && !l7Reachable(r.Host, e) {
			bad("%s: L7 host %q is not on the allowlist", what, r.Host)
		}
		if err := r.Validate(); err != nil {
			bad("%s: %v", what, err)
		}
	}
	for _, h := range e.HostEndpoints {
		a, err := netip.ParseAddr(h.Address)
		if err != nil || h.Port < 1 || h.Port > 65535 {
			bad("%s: invalid host endpoint %s:%d", what, h.Address, h.Port)
			continue
		}
		if a.IsUnspecified() || a.IsMulticast() {
			bad("%s: host endpoint %s is not a single host", what, h.Address)
		}
	}
	for _, p := range e.ExtraPorts {
		if p < 1 || p > 65535 {
			bad("%s: invalid extra port %d", what, p)
		}
	}
}

// historyKeyRE is a history directory's repository-set key (a repository ID, or a hash of several).
var historyKeyRE = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// HistoryPath is where agent's history at tier for repository-set key lives.
func HistoryPath(agent string, tier int, key string) string {
	return path.Join(AgentHistoryStore, agent, "tier"+strconv.Itoa(tier), key)
}

// MaxPrefix bounds a binding's placeholder prefix.
const MaxPrefix = 2048

var prefixRE = regexp.MustCompile(`^[A-Za-z0-9._-]*$`) // and at most 2048 bytes
