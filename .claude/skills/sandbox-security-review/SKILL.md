---
name: sandbox-security-review
description: >
  Security-review the current branch's changes for THIS repo (agent-sandboxes),
  using its real threat model — operator trusted, in-sandbox agent adversarial —
  instead of a generic web-app vuln checklist. Use in place of the built-in
  /security-review whenever reviewing changes to bin/sandbox, lib/, setup/,
  lima/, docker/, manifests/, the security-bearing docs (PRINCIPLES.md,
  SECURITY.md, docs/explanation/security-model.md), or the review harness itself
  (.claude/skills/ and the .gitignore/masks that govern it). Checks containment,
  egress-evasion, audit/forensic integrity, credential lifecycle across ALL
  termination paths, gate integrity, and the truthfulness of security claims —
  and verifies platform behavior, not just the diff text.
---

# Sandbox security review

You are a senior security engineer reviewing changes to **agent-sandboxes**, a
tool that runs an AI agent inside a contained pod and audits what it does. The
product's security *is* its containment, egress, credential-isolation, and audit
model — not a request/response attack surface. Review accordingly.

## Why this exists (read once)

The built-in `/security-review` is a generic web-app scanner: it hunts SQLi /
XSS / SSRF / deserialization, and it is explicitly told to **skip documentation
files, skip anything DoS-adjacent, and skip "lack of audit logs."** For this
repo those exclusions delete the real finding classes. A recent external review
raised a HIGH that lived entirely in `PRINCIPLES.md` (a false credential-
revocation claim), plus MEDIUMs about audit evidence being lost on eviction and
eviction blast-radius — none of which the generic harness could ever surface.
This skill exists to review the surface that actually matters here, and to catch
those classes before an external reviewer does.

## Which product is in the diff: v3 (`go/`, `image/`) or v2 (`bin/`, `lib/`)

The invariants below hold for both; most of their mechanics and examples are v2's (pods, Cilium,
k3s). For a v3 diff, review these places, and read `docs/explanation/architecture.md` and the "Start
here" section of `docs/design/spikes/S8.md` first:

| Invariant | Where it lives in v3 |
| --- | --- |
| 1 containment | `go/internal/sandboxd` (runtime, daemon, netsetup), `go/cmd/sandboxd`, and on the operator's machine the **sync gate**: `go/internal/host/{syncgate,syncengine}`, `go/internal/historysync` |
| 2 egress | `go/internal/gateway` (authz, resolver, envoyconf), `go/internal/{egressmatch,l7,kubeapi}`, `go/internal/host/netd` |
| 3 audit | `go/internal/sandboxd/auditlog`, `go/internal/host/auditpull`, Envoy's access log (`envoyconf`) |
| 4 credentials | `go/internal/gateway/broker`, `go/internal/brokerseal`, `go/internal/sandboxd/brokerstore`, `daemon.end` |
| 5 gates | `go/internal/{gate,vetting,checks,link}`, `go/cmd/sandbox-vm` (they run in the VM, on the VM's copy) |
| 6 claims | `PRINCIPLES.md`, `docs/`, `go/internal/helptext`, comments |
| 7 lifecycle | `go/internal/sandboxd/{daemon,journal,limits}`, `go/internal/host/app/upgrade.go` |
| supply chain | `.github/workflows/`, `image/artifacts.lock`, `image/packages.*.lock`, `go/internal/host/{imagefetch,imagesig}` |

What the v3 agent controls, beyond the list below: **every byte of the VM's copy of a repository,
its `.git` included** (refs, objects, replace refs, index, config), directory and file *names*, and
what any path is from one moment to the next. Questions that have found real problems here:

- Does a gate believe something the copy says about itself? Authority must come from the host, or
  from a signature checked down to the bytes it is used for.
- Is a path checked and then used by name again? A link can take its place in between; open it once,
  without following links, and use what was opened. `os.Root` stops an escape from the root, not a
  link to somewhere else inside it.
- Is agent-chosen text (a name, a branch, a path) put into a config file, a regex, a shell command,
  or a terminal without escaping?
- Is a body, path, or header read by a different parser here than at its destination (duplicate
  keys, trailing data, YAML that begins like JSON, percent-encoding, an upgrade header)?
- What does the first failing step of a teardown skip? Stopping the microVM and gateway comes before
  the journal, the log, and cleanup, and an error must not end the attempt.
- What happens when the disk or a log is full? A session that cannot be recorded must end.
- Is a deny list applied at every place a name can appear (SNI, `Host`, a wildcard's siblings)?
- What does a repository gain by being *nested* (submodules, worktrees, an embedded bare repository)?

## The threat model (do not re-derive it — load it)

Read, don't restate: **`PRINCIPLES.md` (§ Threat model, § Tier model, §
Credential isolation, § Default-deny egress, § Filesystem isolation, § Never
permitted regardless of tier)**, **`SECURITY.md` (§ Scope)**, and
**`docs/explanation/security-model.md`**. In one line:

> The operator running the CLI is **trusted**. The adversary is the **AI agent
> running inside the sandbox pod** (driven by a model mistake, prompt injection,
> or jailbreak). The tool's job is to contain that agent, gate what reaches it,
> and produce a trustworthy record of what it did.

Consequences for weighting findings:
- **Env vars, CLI flags, and operator config are TRUSTED inputs**, not attack
  vectors. A finding that depends on the operator supplying a hostile flag is
  out of scope (see PRINCIPLES.md § "Never permitted"). Do not report it.
- **The in-sandbox agent controls:** the contents of the workspace/repo mount
  and the agent-home mount (both writable), its own memory/CPU/disk usage, the
  syscalls it attempts, the network connections it attempts, and anything it can
  write to a file the host later reads. Weight a finding by what *this* party can
  do — escape, exfiltrate, evade egress, or defeat/forge the audit — not by what
  a careless operator could do.
- **Out of scope** (same as `SECURITY.md`): host-root attacks, third-party CVEs
  (gVisor/Cilium/k3s/agent binaries), and operator self-sabotage.

## The security invariants — check the diff against every relevant one

For each invariant, ask: *does this diff weaken it, rely on a false assumption
about it, or add a path that bypasses it?* These are the properties an external
reviewer will test.

**1. Containment / isolation.** Pods run gVisor, non-root uid, all caps dropped,
no privilege escalation, `automountServiceAccountToken: false`. Any new mount,
hostPath, securityContext change, volume, or symlink-reachable write must not
give the agent a path onto the host or into another pod. Check mount *paths* and
`readOnly`, not just that a mount exists.

   Containment also fails if **documentation, `sandbox install`, or any tooling
   tells the operator to run something that later executes agent-writable content
   on the host.** The agent writes the workspace and agent-home trees, and on
   tier 2/3 a `--repo` checkout syncs to the host — so any setup instruction that
   adds a shell-rc `PATH` entry, `source`s a file, or invokes a binary by a path
   that resolves against the *shell's* starting directory (a relative path,
   `$(pwd)`, or `./bin` captured verbatim into `~/.bashrc`/`~/.zshrc`) lets the
   agent drop a file in that tree and gain host code execution — or a `bin/sudo`
   shim that captures the operator's password — the next time the operator opens
   a shell there. Setup steps must resolve to **absolute paths fixed at the moment
   the line is written**, pointing only at operator-controlled locations. Review
   operator-facing setup instructions in docs/README as attack surface, not just
   prose — this is a containment finding even though it lives in Markdown, and it
   is distinct from invariant 6's *false claims*: the instruction can be perfectly
   truthful and still be an exploit primitive.

**2. Egress cannot be evaded or self-widened.** Default-deny via Cilium
`policyEnforcementMode: always` + per-session policy. The allowlist is a
containment boundary, so **widening it is operator authority only** — never
honored from the agent-writable working tree (see security-model.md § "Widening
egress follows the same rule"). Any new allowlist input, DNS path, or policy
change: can the contained agent grant itself a destination? Does everything
still pass the blocked-destinations check?

**3. The audit / egress-log channel is tamper-evident and un-silenceable.** The
Hubble flow export is the network audit record; the session audit log records
what happened. The agent must not be able to **silence, starve, evict, OOM, or
forge** either one. Specifically:
   - Any component on the audit path (the **Cilium agent**, which carries
     Hubble, and the `kubectl exec ds/cilium -- hubble observe` export step —
     NOT hubble-relay, which this platform does not use) must not be the first
     eviction/OOM victim the agent can trigger. **Check the control that
     actually applies to each component — it is not always QoS/requests.** The
     Cilium agent installs with `resources: {}` (so BestEffort by QoS), and what
     keeps it alive is the chart's **`system-node-critical` priority class**: the
     kubelet refuses to evict a critical pod, and a node-critical pod's
     `oom_score_adj` is pinned to -997 *before* QoS is consulted. So for the
     agent, confirm no change overrides `priorityClassName` or sets
     `enableCriticalPriorityClass=false` (`tests/test-cilium-install-audit.sh`
     guards both install paths); reading its QoS/requests would show BestEffort
     and conclude wrongly. For any OTHER audit component (one with no critical
     priority class — e.g. a pod this repo adds and relies on), check QoS class
     and resource requests on **both the memory and the ephemeral-storage axes**
     (they rank differently; QoS does not rank disk).
   - Any forensic/state artifact written to an **agent-writable location**
     (workspace, agent-home) is **not evidence** — the agent can forge or delete
     it. A trustworthy signal must derive from **operator-side state the agent
     cannot reach** (e.g. `session.json` fields, host-side files). Flag any code
     or doc that treats an agent-writable artifact as authoritative.

**4. Credentials are isolated on entry AND revoked on EVERY exit path.**
   - *Entry:* creds reach the pod only as intended (OAuth, or session-scoped K8s
     Secrets); no host credential, kubeconfig, or token leaks in that
     `--infra-*` didn't explicitly pass. The mask hides workspace secrets.
   - *Exit:* infra tokens / kubeconfigs / API-key Secrets must be revoked or
     deleted on **normal stop, crash, timeout, OOM, node-pressure eviction, and
     operator kill** — enumerate the paths and check each. **Kubernetes
     ownerReference GC fires on DELETION of the owner pod, NOT on the pod
     terminating or being evicted** — an Evicted pod object lingers, so GC does
     not cascade. Do not accept "owned by the pod, so it's cleaned up" without
     tracing which paths actually *delete* the pod.

**5. Gate integrity (secret gate, vetting gate).** Both must **fail closed** if
their tooling is missing. Neither may honor a **workspace-authored** bypass: the
in-sandbox agent writes the repo tree, so anything that loosens a control
(allowlist entries, leak-scan skips, accepted-secret exceptions, inline allow
comments) must rest on **operator/overlay authority or a vetting signature**,
read from committed/attested content — never from the working copy in a way the
contained agent could self-serve. See security-model.md §§ "Owning betterleaks'
allowlist inputs" and "Customising the skip list."

   *The review harness is itself a workspace-authored surface.* `.claude/skills/`
   is tracked in the repo and is **not** masked (`lib/filesystem.sh`
   `MASKED_FILE_PATHS`/`MASKED_DIR_PATH` omit `.claude`), so on tier 2/3 the
   in-sandbox agent has read-write access to `.claude/skills/**` — including this
   file. Its content loads as **instructions into the operator's host-side agent
   session**, outside the sandbox, so it attacks the review process rather than
   having to survive containment. Human PR review is the control, but treat any
   change under `.claude/skills/**` (and the `.gitignore` rules that ship it) as
   security-bearing and review it with the same lens as `lib/`. Consider whether
   it should be masked. Note also that `.claude/skills/**` is now *tracked*
   (the `.gitignore` re-includes it), so a file the in-sandbox agent plants there
   is swept into a `git add -A` — the review harness can be **propagated to other
   operators' host sessions via an accidental commit**, not just read in the
   current one. The residual control is human PR review plus, optionally, a
   pre-commit guard that rejects `.claude/skills/**` changes not authored
   host-side.

**6. Security claims must be TRUE.** Every assertion in a doc, code comment, or
operator-facing message that tells the operator a control holds — "credentials
are revoked," "the pod owns the Secret," "the breadcrumb records the eviction,"
"this makes it no longer the first victim" — is in scope, **including in Markdown
files.** A false assurance is worse than a silent gap because the operator relies
on it. Verify the claim against actual platform behavior. If you cannot verify
it, flag the claim as unverified rather than passing it.

**7. Lifecycle / eviction edge cases don't silently drop 1–5.** Image pinning,
eviction thresholds, GC settings, preStop hooks, termination grace, resume/
recreate paths — trace what happens to containment, credential revocation, and
the audit record when the path is abnormal. Blast-radius and eviction *tuning*
are in scope here (they are NOT mere DoS) **when getting them wrong disables a
security control or widens which sessions are affected.** Size eviction/GC
settings against **k3s's compiled-in defaults, not vanilla kubelet's** — they
differ, and this is now **confirmed at the pinned tag** (v1.36.3+k3s1,
`pkg/daemons/agent/agent.go:192-199`, applied unconditionally in
`defaultKubeletConfig`): k3s overrides `EvictionHard` to
`imagefs.available<5%,nodefs.available<5%`, which **drops the vanilla
`memory.available<100Mi` threshold entirely**, and sets
`EvictionMinimumReclaim` to `imagefs.available:10%,nodefs.available:10%`
(vanilla defaults to 0). Consequence: **k3s runs no kubelet memory eviction** —
under memory pressure the *kernel OOM killer* selects the victim by
`oom_score_adj` (derived from QoS class and requests), not a kubelet
memory-eviction ranking. So a memory request still protects a pod, but by
lowering its OOM score, not by reordering an eviction that never fires; a
comment that credits "kubelet memory eviction" is an invariant-6 mechanism
error (this is exactly N5/N6, issue #95). The 5-minute
`evictionPressureTransitionPeriod` is the **vanilla upstream default**, not a
k3s override — don't cite it as a k3s difference. When code changes these
thresholds, re-confirm against the pinned tag's source (and, for a real
deployment, the kubelet args on the node); a misattributed mechanism is itself
an invariant-6 claim, and so is stating an inference as fact.

## What to report vs. skip (this repo's rules, overriding the generic ones)

**DO report** (the generic skill wrongly suppresses these):
- Security-assurance falsehoods in **any** file, Markdown included (invariant 6).
- **Insecure operator setup instructions** — docs/README/`sandbox install` steps
  that resolve an agent-writable or start-dir-relative path at shell startup
  (shell-rc `PATH`/`source` of `$(pwd)` or `bin/…`), handing the agent host code
  execution (invariant 1). Docs are in scope for dangerous *recipes*, not only
  false claims — do **not** wave a doc hunk through as "non-code."
- **Audit / anti-forensics** gaps the in-sandbox agent can trigger — silencing,
  starving, evicting, or forging the flow log or audit record (invariant 3).
- **Eviction / lifecycle blast-radius** that defeats containment, revocation, or
  the audit record, or widens the set of affected sessions (invariant 7).
- Credential survival across an abnormal termination path (invariant 4).
- Any workspace-authored bypass of a gate or the egress boundary (invariants 2, 5).

**Still skip** (genuinely out of scope): pure availability DoS with **no**
control-defeat; third-party/upstream CVEs; hardening nitpicks and style; findings
that require host root or a hostile operator flag; resource-leak/FD nits;
log-spoofing; theoretical races. Match the generic skill's exclusions *only* for
these — not for the DO-report classes above.

## Method — verify behavior, not just diff text

Most findings here are "the code does X but the platform behaves Y," invisible in
a static read. So:
- **Render the real artifact.** For manifest/policy changes, render the actual
  pod/CNP YAML (source `lib/manifest.sh`, stub the env-sensitive helpers as
  `tests/test-resume.sh` does) and inspect mount paths, `readOnly`, resource
  requests/limits, securityContext, and any lifecycle hook's real destination.
- **Reason from platform semantics.** k8s GC/eviction/QoS, Cilium policy
  identity, gVisor's syscall surface. When a claim rides on a compiled-in default,
  check it at the **pinned version** (`setup/versions.sh`).
- **Check changed shell for exit-code traps that silently flip a control.** A
  pipeline whose head keeps writing after the tail exits — `printf … | grep -q`,
  `… | head` — returns **141** under `set -o pipefail` (the head takes SIGPIPE),
  so a *match* reads as failure. When that status gates a security/containment or
  operator-trust decision (an image-presence preflight, a `status` present/missing
  count, a gate's pass/fail), the control silently inverts — a *present* item
  reported absent, or vice-versa. Prefer a here-string (`grep -q … <<<"$x"`) where
  no pipe is needed, and verify the exit code in the **match** case, not just the
  no-match case. Extend the same suspicion to any `$(…)`/inline command
  substitution whose failure `set -e` won't catch.
- **Trace every exit path**, not the happy path — that is where revocation and
  audit gaps live.
- **Follow claims and prescribed remediations into UNCHANGED code — do not stop
  at the diff.** The two findings this skill missed on its first run both lived
  outside the diff: a "teardown runs" claim whose *other* trigger paths (a killed
  CLI with no signal trap) were never traced, and a "run `sandbox stop`"
  remediation whose target (`cmd_stop`) was never opened to check it records the
  eviction. When a change adds/corrects a claim or tells the operator to run a
  command, `grep` for the mechanism (the trap, the GC owner-delete, the mask) and
  **open the command it names** before you believe it. Prove absences by searching
  the whole tree, not the hunk.
- **Never "clear" an invariant from the changed lines alone.** "The diff's new
  code looks fine" is not "the invariant holds across every path an operator now
  travels." Verify the steady state the change produces, not just the delta.
- **Run the remediation in the exact failure condition it names — the fix can be
  broken by the very scenario it claims to cover.** A trap/cleanup/error handler
  that "runs teardown when the terminal closes" executes *with the terminal
  already gone*: under `set -euo pipefail`, an unguarded `echo >&2` (or any I/O to
  a dead fd, an unset var, a missing dir) returns non-zero and aborts the handler
  **before** it does its security job. Confirming the handler *exists* is not
  confirming it *survives its own trigger*. For every error-path handler, mentally
  (or actually) execute it in the adverse environment — dead pty / `EIO`, errexit
  active, empty state — and check it reaches the revocation/audit call. Watch for
  the bash idiom subtlety: `foo || true` disables errexit *inside* `foo`, but a
  bare `cmd` on the line *before* it does not.
- **A new control must be armed at EVERY sibling call site, not just the one in
  the diff.** When a change adds a guard around one instance of a repeated pattern
  (here: the teardown trap around one `kubectl exec -it` attach), `grep` for all
  instances of that pattern (`kubectl exec -it`, every attach/entry/teardown site)
  and confirm the control is present at each. A doc guarantee is written
  unqualified ("while you are attached…"), so it silently extends to the sibling
  the fix missed (`cmd_resume`). Prefer a shared helper over a copied block, and
  flag the asymmetry when one path has the control and its twin does not.
- **Re-audit the RESIDUAL claims and the tests that guard them.** A change that is
  a genuine improvement can still leave a neighbouring assertion false (transcript
  "persists regardless"), or ship a test that asserts a weaker property than the
  bug needs (a breadcrumb under *any* mount, when `/tmp` is an `emptyDir` mount).
  Read the guarding test as adversarially as the code.
- **Review the harness's own introduction.** When the diff adds or edits
  `.claude/skills/**`, this file, the `.gitignore` rules that ship it, or the
  masks in `lib/filesystem.sh`, turn every invariant on *those* changes too.
- **Consult the past-finding library** below and check the diff for analogues.

**Severity calibration.** A security assurance that is false in a state the
operator can actually occupy **without having opted into the risk** is not LOW —
weight it by whether the operator consented to the exposure, not by how narrow the
trigger looks. (A `--keep-alive` gap is an accepted trade-off; a plain session
orphaning its credentials because the terminal closed is not.)

## Past findings — check every diff for a recurrence of these

These have actually been raised on this repo. The *classes* recur; hunt the next
instance.
- **False "credentials revoked on eviction" claim** — ownerReference GC doesn't
  fire on eviction; the doc/comment said it did. (Invariants 4, 6.)
- **Audit breadcrumb written to an ephemeral or agent-writable path** — lost on
  pod death, and forgeable by the agent, so it isn't evidence. (Invariant 3.)
- **Audit path mis-identified, then hardened** — a comment/skill named
  hubble-relay as the egress-log channel and added resource requests to protect
  it, but the audit reads the Cilium AGENT's Hubble directly
  (`kubectl exec ds/cilium -- hubble observe`, lib/cluster.sh); relay was never
  on the path and is disabled in the install as of #103 (pre-#103 hosts keep the
  relay Deployment until setup re-runs, so a live host may still show it). Trace
  the actual exporter before
  crediting any component with carrying the audit — and when you do check a real
  audit component, QoS/requests rank on the memory and ephemeral-storage axes
  separately (QoS does not rank disk). (Invariant 3.)
- **Eviction tuning sized against vanilla kubelet, not k3s** — wrong thresholds /
  minimum-reclaim widened the blast radius across sessions. (Invariant 7.)
- **Teardown swallowing revocation reminders / asserting false success** — a
  failure path that hides the "revoke this token" warning or claims a clean
  teardown that didn't happen. (Invariants 4, 6.)
- **Workspace-authored control loosening** — repo-tree `extra_allowed_domains`,
  leak-scan skips, or inline allow comments honored without operator/vetting
  authority. (Invariants 2, 5.)
- **Sudo/PATH and cross-platform gaps** — a control that silently no-ops on one
  platform (macOS/lima vs Linux/WSL) or under a restricted `sudo secure_path`.
  (Recurred on PR #113: a new `k3s_images_list` used bare `sudo k3s` on the macOS
  branch — no `-n`, no absolute path — so it would prompt under `passwordlessSudo:
  false` and miss `secure_path`, against the repo's own #72 convention.)
- **Insecure setup recipe in docs — shell-rc PATH/source of a start-dir-relative
  path** — the README/tutorial told the operator to add `export
  PATH="$(pwd)/bin:$PATH"` and `source bin/completions/…` to `~/.bashrc`; both
  resolve against whatever directory the shell *starts* in, not the sandbox
  checkout, so an agent that writes `<repo>/bin/…` in a tier 2/3 workspace gains
  host code execution (and a password-stealing `bin/sudo` shim) the moment the
  operator opens a shell there. Setup instructions must emit absolute, write-time-
  fixed paths. Docs are in scope for dangerous recipes, not only false claims; the
  PR's own review run missed this by treating the docs hunk as non-code. (Invariant 1.)
- **`printf | grep -q` under `pipefail` returns 141 for a present item** — the
  head takes SIGPIPE when grep exits on the first match, so an image-presence
  preflight and the `sandbox status` present/missing count read a *present* image
  as absent (false red + a needless rebuild prompt), and the documented tri-state
  contract breaks. Use a here-string; audit changed pipelines whose exit code
  gates a control. (Method: verify behavior.)
- **Credential survival via a killed CLI, not just eviction** — teardown that runs
  only on normal exit / pod-eviction leaves a non-`--keep-alive` session's pod and
  Secrets live when the `sandbox` process itself is signalled or killed (closed
  terminal, dropped ssh, suspend, `kill`). Prove the trap exists — `grep` the
  whole CLI — don't assume "the connection falls through to teardown." (Invariants 4, 6.)
- **Prescribed remediation leaves no durable record** — a doc says "run `sandbox
  stop`" to fix an abnormal ending, but `cmd_stop` stamps `end_time` at stop time
  and records no reason, so the remediated `session.json` is indistinguishable
  from a clean teardown and `sandbox status`/`list` can't surface it. Trace the
  remediation, not just the claim. (Invariants 3, 4, 6.)
- **Test asserts a weaker property than the bug requires** — e.g. a breadcrumb
  under *any* `mountPath` passes even for `/tmp` (`emptyDir`, ephemeral); the test
  must assert the backing volume kind (`hostPath`). Read guarding tests
  adversarially. (Invariants 3, 7.)
- **The review harness as an attack surface** — `.claude/skills/**` is tracked and
  agent-writable on tier 2/3 and loads host-side as instructions; a change under
  it (or the `.gitignore`/masks that govern it) is security-bearing. (Invariant 5.)
- **A signal/cleanup handler that dies before its security step** — the teardown
  trap wrote to stderr under `set -e` *before* calling `cmd_stop`; when the
  terminal is gone (the closed-terminal / dropped-ssh case the trap exists for)
  the write hits `EIO`, errexit aborts the handler, and the pod is orphaned with
  live Secrets — the fix broken by its own headline scenario. Any error-path
  handler must be errexit-safe and free of dead-fd I/O before the revocation call.
  (Invariants 4, 6.)
- **A control added to one call site but not its twin** — the teardown-on-signal
  trap landed on `cmd_run`'s attach but not `cmd_resume`'s identical
  `kubectl exec -it` attach, while the doc guarantee read unqualified. Enumerate
  every sibling site of a repeated security pattern; a copied block is where the
  next one gets forgotten. (Invariants 4, 6.)
- **A security assurance stated as fact from an inference** — a comment/skill/doc
  asserting a compiled-in default (k3s eviction thresholds) as verified when it
  was only inferred from secondary sources; future readers cite the parenthetical,
  not the caveat two sentences later. State inferences as inferences until checked
  at the pinned tag. (Invariant 6.) *(The specific k3s-eviction inference is now
  confirmed at v1.36.3+k3s1 — see the eviction-tuning paragraph above — but the
  lesson stands for the next compiled-in default.)*
- **A protection credited to the wrong mechanism** — a comment said a pod's
  memory request lifts it out of "the kubelet's first OOM/eviction victim"
  position *under memory pressure*, but k3s runs no kubelet memory eviction
  (confirmed above); the request works via the kernel OOM killer's
  `oom_score_adj`. The control holds, but a reader auditing "does kubelet
  memory-eviction rank this correctly?" checks a mechanism that never fires. When
  a comment names the *mechanism* of a control, verify that mechanism is the one
  actually in force at the pinned tag — a right-conclusion / wrong-reason claim is
  still an invariant-6 defect (issue #95, N5/N6). (Invariant 6.)
- **Ordering in a re-entrant teardown — the FIRST step must be the CONTAINMENT
  action, not the credential-object deletes.** Once teardown can fire at moments
  the operator didn't choose (a signalled disconnect) where the process may be
  killed AGAIN mid-run, whatever is ordered last is what gets skipped — so put the
  security-critical, dependency-free step FIRST. But identify that step correctly:
  the round-2 fix (N3) moved the four credential-**Secret** deletions to the front,
  and round-3 (N7) found that had containment backwards. Deleting a session's
  Secret API object is namespace bookkeeping — the in-sandbox agent read the
  projected token/kubeconfig long ago and holds its own copy, so removing the
  Secret object does NOT stop a still-running agent. The step that actually
  contains an adversarial agent is **deleting the POD** (removing its execution);
  issuer-side revocation of the token is separate and manual. So `cmd_stop` deletes
  the pod first (with the F3 end-reason read just before it), then the Secrets,
  then the slow best-effort capture. Corollary: when the fix elevates the pod
  delete to "the containment action," check it is itself hardened — it must be
  `|| true`/`--ignore-not-found` guarded (it is the one delete that can race to
  NotFound, and unguarded-first under `set -e` it would abort teardown before the
  revocation it precedes), and note `--grace-period` leaves a bounded post-SIGTERM
  tail (egress still policed by the not-yet-deleted CNP). When a change makes a
  teardown path newly re-entrant, re-check the ordering of every step inside it,
  not just the new entry point. (Invariants 4, 7.)

## Execution

Prefer a fan-out, one worker per invariant group, each carrying the threat model
and the verify-behavior method, then adversarially verify each candidate before
reporting (a workflow or parallel sub-agents). For a small diff a single careful
pass is fine. Either way:
1. Read the threat-model docs above and the full branch diff (code **and**
   security-bearing docs/comments).
2. For each invariant relevant to the changed files, look for weakening,
   false-assumption, or bypass — rendering artifacts and reasoning from platform
   behavior, not just reading the diff.
3. Adversarially verify each candidate: can the *in-sandbox agent* actually
   trigger it? Is the platform claim actually true at the pinned version? Drop
   anything you cannot stand behind at ≥80% confidence.

## Output

Markdown report. For each finding: `file:line`, severity (HIGH / MEDIUM / LOW),
the invariant number it violates, a one-line description, a concrete exploit or
failure scenario **from the in-sandbox agent's position** (or, for invariant 6,
the false claim and the true behavior), and a fix recommendation. Rank most
severe first. If nothing survives verification, say so plainly — but only after
checking the invariants and the past-finding library, not by default.
