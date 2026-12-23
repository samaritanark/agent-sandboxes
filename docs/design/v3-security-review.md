# Reviewing v3 for security

[← Documentation](../index.md)

A guide for the security review of the v3 pull request: what v3 claims, where the code that has to
hold those claims is, how each part has been tested, and what has not been. It repeats as little as it
can: [PRINCIPLES.md](../../PRINCIPLES.md) holds the threat model and the
[security model](../explanation/security-model.md) holds the controls.

**Approval is the release gate.** Merging to `master` builds, signs, and publishes v3.0.0 at once
(`.github/workflows/release.yaml`). There is no later step to stop it at.

**Report a vulnerability privately**, not in the pull request: this repository is public. Use a GitHub
security advisory ([SECURITY.md](../../SECURITY.md)) or write to the maintainer. Questions and design
comments are fine on the pull request.

## The model in short

The operator is trusted. The adversary is the agent in the session, through a mistake, an injected
instruction, or a jailbreak. It controls its own microVM, everything it sends to its gateway, the VM's
copy of the workspace (`.git` included), and its own history.

| The attacker has | It must not reach |
|---|---|
| Code execution in the agent's microVM (or gVisor sandbox) | a real credential, a host off the allowlist, another session, your checkout without the sync gate |
| The session's gateway | VM root, or another session's credentials |
| Root in the appliance VM | your machine's files, processes, or network services, beyond the SSH channel and the sync |

Root in the appliance VM **can** read the broker store and other sessions' workspace copies, and can
write false audit records. That is accepted, not overlooked; see
[Accepted risks](#risks-the-review-is-asked-to-accept).

## Reading the pull request

It is about 280,000 added lines, and about 180,000 of those are recorded test cases (`testdata/`).
The hand-written Go is about 55,000 lines without its tests, and the part that holds the boundaries is
the table below. To list the production code alone:

```bash
git diff --stat origin/master...v3 -- go/cmd go/internal ':!*_test.go' ':!*/testdata/*'
```

- `lib/` and v2's tests are unchanged. v2's bash stays as the reference the Go port is compared with.
  `bin/sandbox` gains only the hand-over to v3 (`scripts/v3-handover.sh`).
- Where the port differs from v2 on purpose, the difference is named and explained in
  `go/internal/deviation/deviation.go`.
- `docs/design/spikes/` is the working record, S8 above all. It is history, not a description of the
  result.

## Where to look, in order

Paths are under `go/internal/` unless they start with something else. The order is by what a mistake
would cost.

### 1. The sync gate: the VM to your checkout

The one path by which something the agent wrote reaches your machine as files. The engine treats every
reply from the VM as hostile.

- **Read:** `host/syncgate/classify.go` (`Classify`: which paths are held), `apply.go` (writing without
  following links), `refs.go` and `index.go` (branches and the staged index), `repoconfig.go` (what
  your own git configuration runs), `host/syncengine/engine.go` and `carried.go`.
- **Tests:** `TestHostileVM`, `TestClassify`, `TestKeyCoversHostAliases`, `TestApply`, `TestDecideRefs`,
  `TestIndexRefusals`, `TestCarriedByCommits`, `TestRestorePolicy`.
- **Ask:** is a file that runs by itself on a developer's machine missing from the list? Can a name that
  your filesystem folds (case, Unicode, Windows short names) get past the comparison?

### 2. Credentials: the broker

- **Read:** `gateway/broker/broker.go` (`Decide`: which request earns a credential), `scrub.go` and
  `wsframe.go` (taking it out of responses), `workload.go` (cluster write bodies),
  `brokerseal/brokerseal.go`, `cmd/sandboxd/broker.go` (the short-lived helpers that open entries), and
  on your machine `host/app/runsecrets.go`, `host/app/kube.go`, and `host/app/kubeexec.go`.
- **Tests:** `TestDecide`, `TestOwnCredentialBeside`, `TestReflectedForms`, `TestSealBound`,
  `TestInfraCredentialsEndWithSession`, `TestWorkloadBody`.
- **Ask:** can a request be read one way by the broker and another by the upstream? Can the VM make the
  host send a secret that the operator did not name?

### 3. Egress: the gateway and the session's network

- **Read:** `sandboxd/netsetup/netsetup.go` (the nftables rules), `gateway/resolver`, `gateway/authz`
  (`Decide`), `gateway/envoyconf` (passthrough against interception), `l7/l7.go`,
  `egressmatch`, and `cmd/sandboxd/net_linux.go` (the gateway's own confinement: a user per session, no
  capabilities, a system call filter).
- **Tests:** `TestGatewayRules`, `TestDecide`, `TestWildcardAuthority`, `TestEndToEnd`,
  `TestInterceptEndToEnd`, `TestKubeEndToEnd`.
- **Ask:** do the resolver, the connection check, and Envoy always agree about a name? Is a blocked
  address refused after resolution, on every path?

### 4. The VM and your machine

- **Read:** `host/netd/policy.go` (`Refuse`: what the VM may not reach), `host/app/hostreach.go` (the
  tier 3 endpoints that open an exception), `host/sshx`, `host/auditpull`, `historysync`.
- **Tests:** `TestRefuse`, `TestRefuseFailsClosed`, `TestSupervisor`, `TestRefusals`,
  `TestApplyRefuses`, `TestParentLink`. `archtest` holds the rule that the host binary imports no policy
  or repository-parsing package.
- **Ask:** what else on the host reads bytes that the VM chose?

### 5. The session supervisor

- **Read:** `sandboxd/daemon/daemon.go` (`Start`, `contain`, `finish`, `Reap`, `Reconcile`),
  `sandboxd/runtime/runtime.go` (`SpecOpts`: the workload's hardening), `sessionspec` (`sandboxd` checks
  the spec again), `sandboxd/auditlog`, `daemon/disk.go`.
- **Tests:** `TestHardening`, `TestValidateRefuses`, `TestReconcile`, `TestTeardownIncomplete`,
  `TestAuditFailureEndsSession`, `TestFullDisk`.
- **Ask:** is there an ending after which a microVM, a gateway, or an infra credential is still there and
  nobody is told?

### 6. The launch gates

- **Read:** `gate/scan.go` and `gate/secretgate.go` (the secret scan), `vetting/verify.go`,
  `vetting/attested.go` (content read from the signed commit), `vetting/gate.go`, `mounts`.
- **Tests:** compared with v2's bash on recorded and live cases, plus `TestScanFailsClosed`,
  `TestScanConfigEscaped`, `TestAttestedContent`, `TestCleanTreeChecked`.
- **Ask:** what can a repository say about itself that a gate believes?

### 7. The supply chain

- **Read:** `.github/workflows/release.yaml`, `host/imagesig` (the one signer the binary trusts: that
  workflow on `master`), `host/imagefetch`, `image/build.sh`, `image/artifacts.lock` and
  `image/packages.*.lock` (every input pinned by hash), `scripts/v3-handover.sh`.
- **Ask:** who can change what that workflow runs on `master`, and is that the set of people intended?

## How it has been tested

| What | How | Where it runs |
|---|---|---|
| Unit and adversarial tests | `go test ./...` | CI on Linux for every change; the host packages also on Windows. On macOS by hand |
| The same decisions as v2 | the Go code against v2's bash, on recorded and live cases | CI on Linux |
| The tests themselves | more than 1,800 planted bugs that a test must catch (`go/tools/mutants.py`) | by hand; CI checks only that each still applies |
| Envoy with the broker and the rules | the end-to-end tests in `gateway/envoyconf` | **by hand only**: they need root, Envoy, and the internet, and are skipped in CI. In the last run all passed but `TestWebSocketThroughInterception`, which could not reach its public echo server |
| Whole sessions in a real VM | by hand, on macOS and Linux; results in [S8](spikes/S8.md) | not automated |
| Release signing | a rehearsal of the release workflow | run once by hand; the tag and the GitHub release step have not run |

The whole branch was also reviewed against this threat model on 2026-12-22, by an AI agent with the
repository's own review instructions (`.claude/skills/sandbox-security-review/`), and what it found in
v3 was fixed, except two minor points: L7 rules do not normalize `;` parameters or letter case in a path
([documented as a limit](../how-to/egress-rules.md)), and one the maintainer will send to the reviewer
directly. The earlier external reviews (Appendix C of the
[design](v3-architecture.md#appendix-c--external-review-dispositions-revision-3)) were of the design,
before most of this code existed. **No person outside the project has reviewed the code yet.**

## What the design requires and v3 does not have

The [design](v3-architecture.md) sets conditions for v3.0.0 that are not met. Each needs a decision
before the merge: do it, or record in the design's decision log that the release goes ahead without it.

1. **The red-team range** (§9.1) covers part of what the design asks for. It attacks real sessions from
   the agent, the gateway's user, and root in the VM; its [README](../../go/tools/redteam/README.md)
   lists what it does not cover yet. The design has it run on every release candidate, with a failure
   blocking the release.
2. **The live-agent campaign** (§9.1.4) has not run. OQ-19 says one must run before v3.0.0.
3. **The parity matrix** (§7) does not pass in full, which the design makes the release gate. The
   [parity checklist](v3-parity-checklist.md) goes through its 50 rows: what shows each one on macOS and
   Linux, and what has not been shown. Most rows about a running session have little recorded evidence on
   x86_64 Linux.
4. **Attacks from inside the VM.** Tests play a hostile VM against the host's code. None starts from
   root in a running appliance VM, or from code running as a session's gateway.
5. **`sandbox agent update`** (D-35, row N-25) is not built. Agents are updated with `sandbox rebuild`.
6. **The host does run git on your repository**, which row N-09 and §5.4.1 say it does not. The sync gate
   runs `git config` and other read-only queries there, to learn which files your own git would run
   (`host/syncgate/repoconfig.go`). The configuration it reads is yours: changes to it from the VM are
   held for review.
7. **The system disk is not verified at boot.** The image's signature is checked when it is
   downloaded. After that the host attaches the disk read-only, so nothing in the VM can change it
   (§5.2.5, D-36, row P-22). Under the Lima driver and on Windows it is attached writable.

The checklist lists the smaller differences, such as transcript capture (P-19) and the account check when
a login is renewed (N-17).

## Risks the review is asked to accept

Each is explained in the [security model](../explanation/security-model.md#accepted-risks) or in
PRINCIPLES.md.

- Copilot and Grok hold their real logins, and keep one home per tier between sessions.
- Root in the appliance VM reads the broker store and other sessions' copies, and can write false audit
  records.
- A host allowed with no binding and no rule is not inspected.
- Brokering stops an agent taking a credential, not using it on the hosts it is bound to.
- The sync gate does not judge ordinary content: a Makefile or a workflow comes back like any other work.
- An inline `betterleaks:allow` comment is honored by default; a team overlay can turn that off.
- `.git/config` and `.gitmodules` are not read-only inside the microVM; the sync gate holds changes to
  them.
- With no keychain (headless Linux), the broker's key is a file readable only by its owner.
- The Lima driver, chosen with `--driver lima`, cannot keep the VM from your LAN address.
- Windows has had little testing.

## Trying it

[Installing](../how-to/installing.md#building-it-yourself) covers building the program and the image
from this branch; there is no published release until the merge. [Running tests](../how-to/running-tests.md)
covers the suite. Good first attempts from inside a session: reach an address directly, send a
placeholder to another allowed host, and commit a change to a git hook or `.gitattributes`, then look at
`sandbox flows` and `sandbox sync review` on your machine.
