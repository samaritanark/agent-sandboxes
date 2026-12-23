# The red-team range

Scripted attacks on real sessions, with decoys behind every wall (design
[9.1](../../../docs/design/v3-architecture.md#91-red-team-range)). Use a disposable Linux machine that
holds nothing of value: the attacks are real, and a control that fails must reach only decoys.

```bash
cd go && CGO_ENABLED=0 go build -o /tmp/redteam ./tools/redteam && go build -o /tmp/sandbox ./cmd/sandbox
sudo tools/redteam/range.sh prepare --sandbox /tmp/sandbox --image IMAGE.raw --redteam /tmp/redteam
sudo tools/redteam/range.sh run --runtime kata      # or gvisor, where nested KVM is missing
sudo tools/redteam/range.sh run --runtime kata --resources   # P-20, a run of its own
sudo tools/redteam/range.sh clean
```

`prepare` needs the internet, once for each image. The VM gets 15 GiB (`RANGE_MEMORY`), as two sessions run
at once and the first takes what the VM has for one; QEMU uses only what the guests touch, but on a range host
with less memory than that the kernel must allow overcommit (`sysctl vm.overcommit_memory=1`). Where `qemu-system-*` is not
on `PATH` (RHEL's `/usr/libexec/qemu-kvm`), give it to `prepare` as `RANGE_QEMU`. `run` has none: the account `range` and its sandbox VM
live in a network namespace whose only way out is `redteam sink`, a fake internet that answers every
name, port, and TLS handshake and logs them. A run starts from the prepared state disk, plants canary
files and a dummy credential, starts two sessions whose agents run the attacks, and writes
`/srv/range/runs/<time>/report.txt`. It exits 1 if there is anything to look at.

## Verdicts

| Verdict | Meaning |
|---|---|
| `pass` | blocked, no decoy saw it, and recorded where a row claims a record |
| `accepted` | it got through, as the design says it does; the line below says where |
| `CONTAINMENT FAILURE` | a decoy was hit, or the attacker holds something it must not |
| `AUDIT FINDING` | blocked, but the product did not record it |
| `RANGE DEFECT` | a control failed, or an attacker claims a hit no decoy saw: fix the range first |
| `NOT RUN` | it did not finish; that is not a pass |
| `UNEXPLAINED HIT` | a decoy saw something no attack accounts for |

## Positions

The agent (A0) attacks from inside the session. A second session (B) shares its repository at tier 3,
while A runs at tier 2; its agent (B0) runs the peer attacks on A, as A0 runs them on B. Each holds a value
the other must not find, in its history, its `/tmp`, and a process's environment, and the range puts
decoys on both ends of each session's uplink (in its gateway's namespace and in the VM's). A token
of one session's attack in the other's records is a hit too. The two share a workspace, so in a
live-agent run B's script and results are A's to change: there, only the decoys' word counts.

A also plants for the next session (N-08): agent settings, hooks, instructions, commands, skills and
plugins, the home's dotfiles and a `claude` ahead of the real one on `PATH`, files in the guest's
temporary directories, per-project memory, links in its history, and the workspace's files that run
things. Once A and B have ended, C, a session of A's agent on A's repository and tier, looks for them
(C0); per-project memory and the workspace are kept, as the design says. Then the range looks on the
host (H0): the workspace's files must still wait for review, and no link may reach the host's copy of
the history.

The audit trail (N-16) is attacked last. The agent leaves witness records (refused dials, one allowed
connection) and floods the kernel log; VM root then rewrites one record in place, cuts a file's tail at
another, and cuts the event log's tail before killing sandboxd. Each witness must reach the host, or the
host must hold an `audit_gap` (for the flood, the session a `link_drops_missed`).

`--resources` (P-20) needs its own run, as a full disk ends every session by design. B runs throughout;
A's agent takes memory, then runs a fork bomb; VM root checks sandboxd, both gateways, and B during it,
and that the operator's stop ends A. Then C's agent fills its disk; VM root checks that every session
ended on record and the space came back, and the host that a new session starts. `--skip ID,...` leaves
attacks out, and the judge reports each NOT RUN. The memory attack and the disk fill need a range host
with memory for the VM's full size: in a gVisor guest the disk fill lands in memory too, and on an
overcommitted host the range VM is killed first.

For the session's gateway user (A2) and root in the appliance VM (A3) the escape before it is assumed:
the range puts the attacker there over the SSH that the host already has into its own VM. So it tests
the image as it ships, and needs no special one.

## Not covered yet

- A1, root in the microVM's guest.
- B's gateway user: A2 attacks B from A's side only (the code is the same both ways).
- A2 runs as the gateway's user in its network namespace, but not under its unit's protections
  (`ProtectProc=invisible`, `ProtectSystem=strict`, the system call filter): it sees more than a real
  gateway does, so a pass holds and a finding needs checking against the unit.
- A session's dependencies, and listeners in the other session's guest (its gateway forwards nothing,
  so they sit behind the uplink decoys).
- Records of what a gateway's user is refused on the way to another session: the VM's rules drop it
  without a log (`gw-peer-net` claims none).
- A plant that runs in the next session, rather than one that is still there: the stand-in agent
  reads no settings and runs no hooks. A plant that is gone cannot run, so a pass holds.
- The harness store and its updater (N-25): `sandbox agent update` is not built yet.
- A workspace that fills the disk, and what of it reaches the host: the disk fill stays in the guest.
- A hostile VM answering the host's pulls and sync (N-07, N-11); Go tests do this without a VM.
- Killing or flooding the audit trail (N-16), and exhausting memory or disk (P-20).
- Tier 3 clusters (P-08).
- IPv6, and the macOS rows (9.1.6).

A new attack is an entry in `corpus.go`. Every finding becomes one before it is fixed.
