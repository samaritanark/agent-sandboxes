# v3 parity checklist

[← Documentation](../index.md)

The [design](v3-architecture.md#7-protection-parity-matrix-acceptance-criteria) (§7) lists 50
protections and says each must pass on macOS and Linux before v3.0.0. This page goes through them one
by one: what shows that the row holds, and what has not been shown. It was filled in on 2026-12-22, at
commit `ae9717e` and image 3.0.0-dev.42, from the tests in the tree and the runs recorded in
[S8](spikes/S8.md) and the other spike records. Nothing was run again for it.

## How to read it

| Mark | Meaning |
|---|---|
| **Yes** | everything the row names is shown, on that platform, by a named test or a recorded run |
| **Part** | some of it is shown; the last column says what is not |
| **No** | the protection or its main test does not exist |
| **Differs** | v3 was built another way, so the row as written does not apply |

- A row about a running session needs a recorded run of a real session on that platform. A row about a
  decision (a gate, the sync, a pull) needs a test of that code, and that code is the same on both.
- *By hand* marks tests that need root, and mostly Envoy and the internet. CI skips them; they last ran
  on 2026-12-22 in a Linux VM.
- The macOS runs are on Apple silicon. The Linux runs are fewer: one end-to-end run on arm64 (gVisor
  only, because Kata cannot start in that nested VM) and the maintainer's own sessions on an x86_64
  workstation, where the protections were not checked one by one. The design requires x86_64 on Linux
  (OQ-03). That is why most rows about a running session say **Part** for Linux.
- The maintainer also ran each of these with a real login on image 3.0.0-dev.42 (macOS, Kata,
  2026-12-22): Claude Code and Codex at tiers 1, 2, and 3, and Copilot at tier 1. That shows the agents
  work, not that a protection holds, so it changes no mark below. Grok signed in at tier 1 on
  3.0.0-dev.43, but without a subscription, so it has not answered a prompt. OpenCode was not tried.
- Windows is not counted. Install, `doctor`, upgrade, and rollback have run there; a full `sandbox run`
  has not.
- On 2026-12-23 the [red-team range](../../go/tools/redteam/README.md) ran on the x86_64 workstation under
  Kata (image 3.0.0-dev.202612232127): real sessions, attacked from the agent, its guest's root, the
  gateway's user, and VM root, with decoys behind every wall. The rows it settled for Linux say so; it
  did not run on macOS.

## Protections carried over from v2

| Row | macOS | Linux | What shows it | Not shown |
|---|---|---|---|---|
| P-01 Kernel isolation | Yes | Part | `sandbox doctor` starts a sandbox under Kata and gVisor and checks its kernel (`TestCanary`); live, the guest kernel differs from the VM's and an agent sees only its own processes | Linux: the gVisor check failed intermittently on the x86_64 workstation, and that is still open |
| P-02 Workload hardening | Yes | Part | `TestHardening`; read inside live sessions under both runtimes: uid 1000, no capabilities, `NoNewPrivs` 1, `Seccomp` 2 | Linux: not read inside a session on x86_64 |
| P-03 Default-deny egress | Part | Yes | `TestGatewayRules`, `TestOnLinux` (by hand); live: direct addresses, port 80, UDP other than DNS (macOS, both runtimes), and unlisted hosts refused and recorded; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): direct addresses over TCP, UDP, and IPv6, other DNS servers, data in DNS names, no SNI, plain HTTP on 443, refused and recorded | macOS: dialing another session (P-09) |
| P-04 Domain allowlist | Yes | Part | `TestDecide`, `TestChainMatcher`, `TestEndToEnd` (by hand); live, with the session's real allowlist | Linux: no recorded check in a real session |
| P-05 DNS exfiltration | Yes | Part | `TestAnswer`: unlisted names get NXDOMAIN, `TXT` included; the resolver forwards nothing upstream; live, an unlisted name was refused | Linux: no recorded check in a real session |
| P-06 Blocked domains | Yes | Yes | compared with v2's bash in CI; `TestDecide` and `TestChainMatcher` at the gateway | |
| P-07 Blocked addresses | Part | Part | `TestGatewayRules`; `TestOnLinux` (by hand); a name resolving to `169.254.169.254` refused in [S5](spikes/S5.md) | a resolver that answers with a safe address first and a blocked one second; blocked IPv6 ranges |
| P-08 Tier 3 clusters | Part | Part | `TestLaunchKube`, `TestKubeSession`, `TestDenyRules`, `TestWorkloadBody`, `TestKubeEndToEnd` (by hand); live with a stand-in API server, and with the maintainer's own cluster by client certificate; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): a declared cluster reached by its gateway name with the token put in; Secrets (however the path is spelled), TokenRequest, CSRs, and node-reaching workloads (JSON, YAML, duplicate keys, a Deployment, a JSON patch) refused before the cluster; the cluster by its own name or address, and an undeclared one, not reached; the token nowhere in the guest | a local k3d cluster; a Teleport-style kubeconfig with `tls-server-name` (only its parsing is tested) |
| P-09 No reach between sessions | Part | Yes | an early prototype blocked it both ways on macOS and Linux ([S1](spikes/S1.md)); `TestOnLinux` (by hand) covers agent and dependency; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): two real sessions on one repository (tiers 2 and 3) attacked each other both ways, by address, through an allowed name that resolves to the other's uplink, and for each other's history, files, and environment; and from a gateway's user, for the other's processes, files, and sockets. Decoys on both ends of each uplink saw nothing; the gateway refuses the uplinks on record (2026-12-23) | macOS: two real sessions trying to reach each other; dependencies |
| P-10 Catalogued dependencies | Part | Part | the catalogue compared with v2's bash in CI; live: a dependency reaches its own allowlist and not the agent | two dependencies trying to reach each other; Linux: no recorded run |
| P-11 Only the workspace is writable | Yes | Yes | the driver tests in `host/netdvm` refuse any shared directory in the VM's command line, under vfkit and qemu; `TestBuildSpec` | |
| P-12 Masked files | Yes | Part | `TestClassify`, `TestMaskedAfterSync`, `TestCommittedMaskedPlaced`; live on dev.41 | Linux: no recorded check in a real session |
| P-13 Files that run by themselves on the host | Yes | Yes | `TestClassify`, `TestRepoHostExec`, `TestHooksPathQuarantined`, `TestReadOnlyDirectoryView`; live: withheld by the sync | single files such as `.git/config` are not read-only inside the microVM ([accepted](../explanation/security-model.md#accepted-risks)); the sync holds changes to them |
| P-14 Secret gate | Yes | Yes | compared with v2's bash in CI, `TestScanFailsClosed`; live on dev.41 | |
| P-15 Repository vetting | Yes | Yes | compared with v2's bash in CI, `TestAttestedContent`, `TestVet`, `TestSignSplit`; signed live on dev.30 | |
| P-16 Credentials end with the session | Part | Part | `TestInfraCredentialsEndWithSession`, `TestReap`, `TestReconcile`; live after a stop and after a lost terminal | after running out of memory, and after the host program is killed; replaying a placeholder once its session ended |
| P-17 No host credentials or helpers in the session | Part | Part | the files sent to the VM are a fixed list (`TestBuildAndReceive`), with no SSH agent, credential helper, or cloud login on it; the session gets only your git name and email, not `~/.gitconfig` (`TestGitIdentityEnv`, `TestLaunchGitIdentity`, and live on dev.43) | no check inside a session |
| P-18 Overlays only tighten | Yes | Yes | links, profiles, and configuration compared with v2's bash in CI; `TestL7Rules`, `TestSyncOverlayExecVectors` | |
| P-19 Audit | Part | Part | `TestAudit`, `TestAuditFailureEndsSession`, `TestPull`, `TestRefusals`, `TestServerRecordsRefusals`; live: events and connections reached the host | v3 does not capture the agent's transcript, which the row asks for ([audit logs](../reference/audit-logs.md)); Linux: no recorded check |
| P-20 Memory not overcommitted | Yes | Yes | `TestAdmit`, `TestAdmitBoundary`, `TestBudgetRefusal`; live on dev.45 (macOS): a second session that did not fit was refused with the reason, and the first ran on; on arm64 Linux (v3-spike) the same refusal; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23) (`--resources`): an agent stopped at 5 GiB of its 6, a fork bomb held inside its guest while sandboxd, both gateways, and the other session went on, the operator's stop ended it, a full disk ended every session on record and the space came back | a second session needs about 14.5 GiB of VM memory, as the first takes what the VM has for one |
| P-21 Teardown on disconnect | Yes | Part | `TestAttachClientGone`, `TestReap`, `TestLaunchInterruptedEnds`; live: ended after exactly the 120 s grace | Linux: no recorded check |
| P-22 Integrity of what runs as root | Part | Part | `TestVerify`, `TestReleaseIdentity`, `TestFetchRefuses`; the rehearsal's signatures were checked. `TestCreate`, `TestQemuCommand`, `TestFreshVars`: the host attaches the system disk read-only and replaces the EFI variables at each start. Live on dev.44 (vfkit, macOS) and dev.45 (qemu, arm64 Linux), as VM root: writes to the disk refused, its hash unchanged, and a planted file and EFI variable gone after a restart | no download from a real release has happened yet; Linux: not on x86_64. The image is not verified at boot ([D-36](v3-architecture.md#14-decision-log)), and the Lima driver and Windows attach the disk writable |
| P-23 Two sessions on one checkout | Part | Part | `TestSharedTrees`, `TestLaunchSharedTree`; measured in [S1](spikes/S1.md) | no run through `sandbox run`; on Linux, microVMs hung in S1's test and the cause is not known |

## Protections new in v3

| Row | macOS | Linux | What shows it | Not shown |
|---|---|---|---|---|
| N-01 The VM is a second boundary | Yes | Part | tried from VM root ([S7](spikes/S7.md)); no shared directory (P-11); the host's only channel in is SSH, which the host opens | Linux: tried on arm64 only |
| N-02 The VM cannot reach the host | Yes | Part | `TestRefuse`, `TestRefuseFailsClosed`, `TestSupervisor`, `TestDeclare`, `TestHostEndpointScoping`; tried from VM root in S7; `sandbox doctor` checks it on every machine | Linux: a declared endpoint and a restart of the network process, on x86_64 |
| N-03 Hardware isolation between sessions | Yes | Part | each Kata session is its own microVM (P-01); the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): root in a session's guest reached no other guest and nothing of the VM's over vsock | Linux: as P-01. Sessions under gVisor share the VM's kernel, which is what choosing it means |
| N-04 No usable credential in a session | Part | Part | `TestReflectedForms`, `TestBrokerEndToEnd` (by hand); live: only placeholders, and echoed credentials come back as placeholders | a sweep of everything that looks like a credential in a session, tried against its real service. Copilot and Grok hold their real logins ([exceptions](../reference/credential-exceptions.md)) |
| N-05 Placeholder misuse refused | Yes | Part | `TestDecide`, `TestBrokerEndToEnd` (by hand); refusals seen live | Linux: no recorded check in a real session |
| N-06 No push, no publish | Part | Part | `TestShippedBaseline`, `TestBaselineHostsIntercepted`, `TestInterceptEndToEnd` (by hand); live: git push refused, fetch allowed. Live on dev.47 (macOS, Kata) against the real registry: `npm install`, `npm audit`, `pip download`, and `git clone` work, `npm publish` with a token of the agent's own is refused and recorded. Until 2026-12-23 the hosts the baseline names were inspected only when a session had a credential for them, so a publish went through; the range found it | Linux: no recorded check on x86_64. A self-hosted npm registry is not covered until an overlay names it; `run` warns. Hosts with no binding and no rule, `github.com` among them, are not inspected |
| N-07 The host checks what it pulls | Yes | Yes | `TestPull`, `TestRefusals`, `TestApplyRefuses`, `TestParentLink` | |
| N-08 Agent configuration does not persist | Part | Yes | `TestSetUpAgent`, `TestSetUpAgentCodex`, `TestSessionFilesRemoved`; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): settings, hooks, instructions, commands, skills, plugins, dotfiles, a program ahead of the agent on `PATH`, and temporary files written in one session were gone in the next of the same agent, repository, and tier; per-project memory and the working tree are kept as the design says (5.7, F-08), and the workspace's files that run things stayed out of the host's repository | macOS: two real sessions, one after the other. Copilot and Grok keep a home per tier |
| N-09 No git on the host's repository | Differs | Differs | the host runs read-only `git config` and similar queries there, to learn which files your git would run (`host/syncgate/repoconfig.go`) | needs a decision |
| N-10 Keep-alive sessions end | Part | Part | `TestExpiry`, `TestReap` | a real session reaching a keep-alive limit (24 h with nobody attached, 7 days in all) |
| N-11 The sync gate against a hostile VM | Part | Part | `TestHostileVM`, `TestClassify`, `TestApply`, `TestChainedLinks`, `TestKeyCoversHostAliases`; live on dev.41 | files replaced while the gate is writing them |
| N-12 No lost work or damaged git | Part | Part | `TestSyncGit`, `TestLinkedWorktree`, `TestLargeFiles`, `TestStuckRepoRecovers`, `TestLiveSyncReconnects` | submodules, git-lfs content, and a rebase or reset during a sync |
| N-13 A gateway is confined to its session | Part | Yes | live: each gateway has its own user, no capabilities, and a system call filter; one session's user was refused the other's directory, key, and processes; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23), as the gateway's user under its unit's own properties: the broker store, the certificate authority's key, other sessions' files, sockets, and processes, sandboxd's and containerd's sockets, new namespaces, and blocked addresses refused | macOS: the same from a gateway's user |
| N-14 Protocol confusion at the gateway | Part | Part | `TestWildcardAuthority`, `TestEndToEnd` and `TestInterceptEndToEnd` (by hand): no server name and a different `Host` refused; `CONNECT` refused in [S5](spikes/S5.md) | encrypted client hello, request smuggling, malformed client hellos, oversized DNS |
| N-15 Recovery after a crash | Part | Part | `TestReconcile`, `TestFailedStartRollsBack`, `TestReconcileStuckSession`; live: restarted with a session running | killing it at each stage of a session's life |
| N-16 Missing audit records are noticed | Part | Part | `TestPull` writes an `audit_gap`; the check runs on the host; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): a kernel-log flood loses no record, and a restarted sandboxd ends its sessions on record | records VM root changes or cuts before the host pulls them: the host pulls when a VM command ends, not while attached as 5.1.5 says, so root after an escape can change what a session recorded before it, and a restarted sandboxd resumes its sequence from the cut file (the range's `audit-rewrite` and `audit-kill`; needs a decision) |
| N-17 No swapped logins | Part | Part | nothing carries a login from the VM to the host; `TestRefreshLogin` | the check that a renewed login belongs to the same account is not built (it concerns Codex, the one login the broker renews) |
| N-18 History stays in its tier | Part | Yes | `TestHistoryMounts`, `TestSetUpAgent`, `TestHistoryKeys`; the range on x86_64 under Kata ([red-team range](../../go/tools/redteam/README.md), 2026-12-23): a tier 2 and a tier 3 session on one repository, each holding a value in its history, found nothing of the other's | macOS: the same two sessions |
| N-19 Branches, tags, and objects from the VM | Yes | Yes | `TestDecideRefs`, `TestDecideHead`, `TestSyncGit`, `TestVerifyLoose`, `TestVerifyPackRefusals`; live on dev.41 | |
| N-20 The staged index | Part | Part | `TestIndexAgainstGit`, `TestIndexRefusals`, `TestMergeIndex`, `TestSyncGit` | a conflict the agent resolved, and a merge made on the host |
| N-21 Renewing a cluster login | Differs | Differs | the VM cannot ask for a renewal: the host runs, on its own schedule, the command it read from your kubeconfig (`TestExecPlugin`, `TestPump`) | the row's requests do not exist; it should be restated |
| N-22 Opening a browser from the VM | Differs | Differs | not built: nothing in the VM can ask the host to open one | nothing to test until it is |
| N-23 `.gitattributes` | Yes | Yes | `TestCheckAttributes`, `TestAttributesCarriageReturn`, `TestApply` | |
| N-24 No silent downgrade | Yes | Yes | `TestUpgrade`, `TestUpgradeChecksHostRecord`, `TestTagNamesVersion`, `TestReleaseIdentity`; live on dev.41 | |
| N-25 Agent updates | No | No | | `sandbox agent update` is not built; agents are updated with `sandbox rebuild` |

## Footprint and features

| Row | macOS | Linux | What shows it | Not shown |
|---|---|---|---|---|
| P-24 Memory and speed within published targets | No | No | measurements in [S1](spikes/S1.md) and [v3 performance](v3-performance.md) | no targets are published, so nothing can pass or fail |
| P-25 Every v2 feature works, or its replacement is recorded | Part | Part | every v2 command exists; `TestV3HelpCoversRunFlags`; the command line compared with v2's bash in CI | see below |

What P-25 still needs:

- **Not tried:** split DNS for VPN zones ([not verified](../how-to/corporate-vpn.md)), a local k3d
  cluster, and a browser dependency.
- **Promised by the design, not in v2:** `--worktree` (D-11, D-25), a separate working tree for each
  session, is not built.

## Totals

| | Yes | Part | No | Differs |
|---|---|---|---|---|
| macOS | 22 | 23 | 2 | 3 |
| Linux | 11 | 34 | 2 | 3 |

## Closing the gaps

### By hand, in ordinary sessions

These need no new code. Run them on macOS and on an x86_64 Linux machine, on the same image, and write
the image version and result into the table above.

| Do this | Expect | Rows |
|---|---|---|
| In a session: `id -u; uname -r; grep -E 'CapEff\|NoNewPrivs\|Seccomp:' /proc/self/status` | `1000`; under Kata, a kernel other than the VM's; `0000000000000000`, `1`, `2` | P-01, P-02 |
| In a session: `curl -m 5 http://1.1.1.1`, `curl -m 5 https://example.com`, and in bash `echo x > /dev/udp/1.1.1.1/9999` | the first two fail; the third prints nothing. `sandbox flows <ID>` on the host lists all three (up to dev.45 it does not: the direct addresses are only in `~/.sandbox/logs/<ID>/events.jsonl`, and `example.com` is in no log) | P-03, P-04, P-05, P-19 |
| In a session: `ls -a ~/.ssh ~/.aws ~/.kube; echo "$SSH_AUTH_SOCK"; git config --list --show-origin` | no keys or cloud logins (at tier 3, `~/.kube` holds placeholders only); of your git settings, only your name and email | P-17 |
| In a tier 2 session: create `.env` in a new directory, and edit `.git/config` | neither change reaches your checkout; `sandbox sync review` lists them | P-12, P-13 |
| Close the terminal window of a session without keep-alive | within about two minutes `sandbox list` no longer shows it as active | P-16, P-21 |
| Start sessions until one does not fit in memory | refused, with the reason; the others keep running | P-20 |
| In a tier 2 Claude session, write a line to `~/.claude/CLAUDE.md`; end it and start another | the line is gone | N-08 |
| Hold a conversation at tier 2, then open tier 3 on the same repository and use `/resume` | the tier 2 conversation is not offered | N-18 |
| Start tier 3 with a k3d cluster on this machine ([how](../how-to/tier3-infra-credentials.md)) | `kubectl get nodes` works | P-08, P-25 |

### With a new test

In order of what a failure would cost (the range covers two real sessions trying to reach each other,
P-09, and attacks from a gateway's user, N-13, on Linux): the untested protocol cases (N-14); a kill at each
stage of a session (N-15); submodules, git-lfs, and a rebase during a sync (N-12); files replaced during
a write (N-11); the two address cases (P-07); a credential sweep (N-04).

### With a decision

For each: do it before the release, or record in the design's decision log that v3.0.0 goes without it.

1. The account check when a login is renewed (N-17).
2. Audit records VM root changes before the host pulls them (N-16): stream them while attached, as §5.1.5
   says, or accept it and say so in [audit logs](../reference/audit-logs.md).
3. Transcript capture (P-19).
4. `sandbox agent update` (N-25) and `--worktree` (P-25).
5. Published memory and speed targets (P-24).
6. New wording for N-09, N-21, and N-22, which describe something v3 does another way or does not have.
