# CLI Reference

[← Documentation](../index.md)

In v3, `sandbox` is a single binary on your machine (the host). Some commands run
on the host itself; the rest are forwarded over SSH to the policy layer inside
the sandbox VM, which runs them and streams the output back. You type every
command the same way; the split only matters when you read an error message.

Every command takes `--help`.

## Host commands

These run on your machine. They manage the VM, your secrets, agent logins, and
the files that sync between your repositories and the VM.

```text
sandbox install [OPTIONS]
  --image-ref <REF>         the release image (default: this sandbox's version from
                            ghcr.io/samaritanark/agent-sandboxes-image); its
                            signature is checked before it is used
  --dev-image <PATH>        a development image instead (raw; qcow2 for --driver
                            lima); its signature is not checked
  --vm-cpus <N>             default: host CPUs less 2, at least 4
  --vm-memory <GiB>         default: host memory less 6 GiB, at least 8
  --vm-disk <GiB>           state disk, default 60
  --driver <vfkit|qemu|hyperv|lima>
                            vfkit (macOS), qemu (Linux), and hyperv (Windows)
                            are the defaults; their only network is sandbox
                            netd, which keeps the VM from reaching this machine.
                            lima cannot block your LAN address
  --vfkit <PATH> | --qemu <PATH> | --limactl <PATH>
                            the hypervisor binary to use (default: on PATH)
  --skip-v2-migration       do not look for a v2 install to carry over
sandbox setup ...           alias of install

sandbox upgrade [--image-ref <REF> | --image <PATH>] [--allow-downgrade]
                            replace the VM's system disk, keeping its state disk:
                            this sandbox's release image by default (signature
                            checked), another release, or a development image
sandbox upgrade --rollback  put back the system disk the last upgrade replaced

sandbox uninstall [--keep-vm] [--purge]
  Deletes the VM and its SSH keys. On a terminal it then asks, kind by kind,
  whether to delete your state in ~/.sandbox (secrets, withheld changes and
  sync state, logs, settings and profiles). Without a terminal it keeps them.
  --purge deletes all of them without asking. ~/.sandbox is shared with a v2
  install: --purge deletes v2's secrets, agent homes, logs, and profiles too.

sandbox migrate [--remove-v2] [--yes]
  Carries a v2 install over (install runs this when it finds one). See
  Upgrading from v2.

sandbox vm start | stop | status | shell
  shell opens a root shell in the VM for debugging; it is recorded on the host
  in ~/.sandbox/logs/vm-shell.log.
sandbox status [SESSION_ID]  without an ID, same as: sandbox vm status; with
                            one, that session's state, repositories (marking
                            its --history-repo), allowlist size, and the
                            domains `sandbox allow` added
sandbox doctor              checks the driver, netd, the VM's reachability and
                            version, /dev/kvm in the VM, and that the VM cannot
                            reach this machine

sandbox onboard [--agent claude|codex] [--dry-run] [--from-auth-json FILE]
  Seals an agent's login into the VM's credential broker. See
  Onboarding agents.

sandbox secret set <NAME> [--from-file PATH | --from-env[=VAR]]
                   [--bind HOST[,HOST]... [--inject KIND] | --allow-readable]
sandbox secret bind <NAME> (--bind HOST [--inject KIND] | --allow-readable | --withhold)
sandbox secret list
sandbox secret delete <NAME>
  KIND is bearer (default), basic, header:NAME, or query:NAME. See Secrets.

sandbox sync review [--apply <ID> | --discard <ID>]
sandbox sync once --repo <PATH>
  review lists the workspace changes the sync gate withheld from your
  checkouts, with a diff, and applies or discards one; it first warns of any
  repository whose sync is failing. once runs one sync pass.

sandbox flows <SESSION_ID>  the session's gateway records (see Audit logs)

sandbox setup-proxy-cert [...]
  Finds a corporate TLS-intercept proxy's root CA in this machine's trust
  store and writes it to ~/.sandbox/extra-ca-certs/proxy-ca.crt. It applies
  from the next session; nothing is rebuilt.
```

## Commands run in the VM

```text
sandbox run [OPTIONS]
  --agent <claude|codex|opencode>   default: claude
  --tier <1|2|3>                    default: 1
  --profile <NAME>                  numeric 1|2|3 aliases --tier; a name resolves
                                    ~/.sandbox/profiles/<name>.yaml or the
                                    overlay's profiles/<name>.yaml
  --repo <PATH>                     required for tier 2 and 3; repeatable. One repo
                                    is mounted at /workspace; several at
                                    /workspace/<basename>
  --allow-domain <DOMAIN|IPv4>      repeatable; the block list still applies
  --base-url <URL>                  opencode's endpoint (overrides OPENCODE_BASE_URL)
  --infra-token <[NAME=]PATH>       tier 3; brokered to the --infra-endpoint hosts
                                    as $INFRA_TOKEN or $INFRA_TOKEN_<NAME>
  --infra-endpoint <URL>            tier 3, repeatable
  --name <NAME>                     a label for the session
  --keep-alive                      keep the session after you detach
  --runtime <kata|gvisor>           default: runtime: in ~/.sandbox/config.yaml,
                                    else kata (see Kata or gVisor)
  --dry-run                         print the session spec and start nothing
  --i-accept-unmasked-secrets       see Vetting and secret exceptions
  --i-accept-unvetted-repo
  --i-accept-vetting-drift

sandbox resume <SESSION_ID> [--keep-alive]
sandbox list
sandbox stop <SESSION_ID>
sandbox logs <SESSION_ID>
sandbox cleanup [--older-than DAYS]       default: 90
sandbox check <WORKSPACE_PATH>
sandbox rebuild [--agent NAME] [--tier3] [--no-cache]
                [--codex-version VER] [--opencode-version VER]
sandbox profile save | list | show | delete ...
sandbox mask add --repo <PATH> <RELPATH>...
sandbox mask list --repo <PATH>
sandbox exceptions add | list | migrate --repo <PATH> ...
sandbox vet --repo <PATH> [--message <MSG>] [--yes]
sandbox vet --status --repo <PATH>
sandbox link ...
sandbox version
```

The flags, messages, and exit codes of these commands are v2's, except where
this page says otherwise.

### What changed from v2

- **`run`** starts a session as Kata microVMs (or gVisor sandboxes) in the VM instead of a pod. The
  repositories you name are synced into the VM before the launch and back while
  the agent runs; see [Architecture](../explanation/architecture.md#workspace-sync).
  The agent's login comes from the credential broker (`sandbox onboard`), not
  from a directory the agent can read. A profile's `secrets:` are brokered,
  readable, or withheld according to each secret's binding, and `run` prints
  which. `--dry-run` prints the session spec (JSON) instead of v2's manifests.
- **Warnings pause the launch.** When `run` (or `resume` recreating a session)
  has printed warnings, such as a cluster-admin kubeconfig or an agent whose
  login cannot be brokered, it asks `==> N warnings above. Start the session?
  [Y/n]` before it starts anything, because the agent's screen covers them once
  it attaches. Enter starts it; `n` (or Ctrl-D) starts nothing and records the
  session as declined. Without a terminal (a script, CI) it does not wait.
- **`--runtime`** is new: a session runs under Kata (the default) or gVisor.
  See [Kata or gVisor](../how-to/runtimes.md).
- **`--infra-token`** is brokered: the agent's variable holds a placeholder, and
  the gateway puts the token into requests to the `--infra-endpoint` hosts as a
  bearer token.
- **`resume`** syncs the session's repositories before it reattaches. A session
  that has stopped is recreated from its record, under its own ID, with its
  repositories, runtime, extra domains, and profile's dependencies: the
  workspace gates run again, and the agent resumes its conversation.
- **`flows`** reads the gateway's records, not Hubble.
- **`allow`** widens a running session as before; its gateway restarts Envoy to
  take the new allowlist, which resets the agent's open connections (the session
  stays). An IPv4 address works as an entry, here and in `--allow-domain`: the
  agent reaches it directly over TCP on 443 and the declared extra ports (v2
  wrote it into the network policy as a name, which never matched).
- **`status`** reports the VM; there is no cluster to report.
- **`rebuild`** builds the agent images inside the VM. Each image is recorded by
  digest, and `image-builds.log` records the digest rather than the agent's
  version.
- **`onboard`** puts a login into the broker; it no longer copies files into
  `~/.sandbox/agent-home`.

### Removed

- `configure-network`: the VM follows your machine's networking.
- `install` and `uninstall` no longer take v2's cluster flags (`--pod-cidr`,
  `--service-cidr`, `--apiserver-port`, `--dns`, `--keep-*`).
- `run --homedir` (and `SANDBOX_AGENT_HOME_OVERRIDE`) is deprecated: it is still
  accepted but has no effect, since there is no agent home to point at, and a
  launch warns when either is given. It will be removed in a future release.
- `list` names a session over several repositories after its `--history-repo`,
  or else its first repository, with the count of the others
  (`rbac+34/claude`) instead of `multi/claude`; a `--name` is shown as given.
  `status <SESSION_ID>` describes one session.
- A masked file that git tracks (a security team's canary `.env`, a committed
  `.npmrc`) is in the sandbox as git has it (committed, or staged with
  `git add`), so git there no longer sees it deleted; only changes you have
  not `git add`ed stay on your machine. The secret
  gate reports a secret in such a file as committed (the agent can read it)
  instead of masked, and does not block on it.

### Not available yet

- Resuming a stopped tier 3 or opencode session, or one whose profile binds
  secrets: `resume` says why and prints the `run` command for an equivalent
  session. Other stopped sessions are recreated (see What changed).
- Renewing an exec plugin's credential after you detach from a `--keep-alive` session (it is
  renewed while you are attached; see [Tier 3 infra credentials](../how-to/tier3-infra-credentials.md)).
- Brokering the copilot and grok logins: they run with their own login, as in
  v2 (see [Onboarding agents](../how-to/onboarding-agents.md#copilot-and-grok-not-brokered)).
- The attest offer at launch (run `sandbox vet --repo` on your machine instead),
  and `vet` setting up git signing for you.

## Session naming

- Tier 1: `<agent>`, for example `claude`
- Tier 2 or 3, one repo: `<repo-basename>/<agent>`, for example `my-project/claude`
- Tier 2 or 3, several repos: `multi/<agent>`

`--name` sets your own label. The name appears in the launch banner and in
`sandbox list`.

## Session ID format

`ses-<YYYYMMDD>-<HHMMSS>-<4hex>`, for example `ses-20260401-143022-a7b3`.

## Related

- [Installing](../how-to/installing.md) and [Upgrading from v2](../how-to/upgrading-from-v2.md)
- [Onboarding agents](../how-to/onboarding-agents.md)
- [Secrets](../how-to/secrets.md) and [Egress rules](../how-to/egress-rules.md)
- [Configuration](configuration.md)
