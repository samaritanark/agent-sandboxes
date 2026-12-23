# Installing

[← Documentation](../index.md)

v3 has two parts: the `sandbox` host binary on your machine, and an appliance
VM that runs everything else (the policy layer, `sandboxd`, the agents' Kata
microVMs or gVisor sandboxes, and each session's gateway). `sandbox install` creates the VM from an
appliance image.

`sandbox install` downloads the release image of its own version from
`ghcr.io/samaritanark/agent-sandboxes-image` and checks its signature before
using it (see [Updating](updating-the-cli.md#releases-and-their-signatures)).
You can also [build both parts yourself](#building-it-yourself).
Coming from v2? Read [Upgrading from v2](upgrading-from-v2.md) first; the
install below also carries a v2 install over.

## 1. Check the requirements

- **macOS 15 or later on Apple M3 or later** with [vfkit](https://github.com/crc-org/vfkit)
  (`brew install vfkit`).
- **Linux on arm64 or x86_64** with `qemu-system-<arch>` and access to
  `/dev/kvm` (your user in the `kvm` group).
- At least 4 CPUs and 8 GiB of memory to give the VM, and 60 GiB of disk.
- **Windows 11 Pro or Enterprise on x86_64** with Hyper-V turned on; see
  [Windows](platforms/windows.md) for what differs there.

## 2. Get the host binary

Download it from the [releases](https://github.com/samaritanark/agent-sandboxes/releases)
and check it. On macOS and Linux:

```bash
v=3.0.0; p=darwin-arm64      # the release, and darwin-arm64, linux-amd64, or linux-arm64
u=https://github.com/samaritanark/agent-sandboxes/releases/download/v$v
curl -fLO "$u/sandbox-$v-$p" -fLO "$u/sandbox-$v-checksums.txt"
shasum -a 256 --check --ignore-missing "sandbox-$v-checksums.txt"     # must say OK
mkdir -p ~/bin && install -m 755 "sandbox-$v-$p" ~/bin/sandbox        # any directory on your PATH
```

The checksum shows the download is whole. To check who made it, verify its
signature with `cosign`; see [Releases and their
signatures](updating-the-cli.md#releases-and-their-signatures). On Windows,
download `sandbox-X.Y.Z-windows-amd64.exe`; see [Windows](platforms/windows.md).

## 3. Install

```bash
sandbox install
```

`install` downloads the image and checks its signature. It then:

1. Sizes the VM from the host: CPUs less 2 (at least 4), memory less 6 GiB
   (at least 8 GiB), and a 60 GiB state disk.
2. Makes the VM's SSH keys and its seed in `~/.sandbox/vm/`, including your
   extra CA certificates (`~/.sandbox/extra-ca-certs/`).
3. Creates the credential broker's store key and keeps it in your login
   keychain (macOS, item `agent-sandboxes broker key`) or in
   `~/.sandbox/broker.key`, mode 0600 (Linux).
4. Boots the VM, waits until it answers, and pushes the broker key.
5. Looks for a v2 install and carries it over (see
   [Upgrading from v2](upgrading-from-v2.md)); `--skip-v2-migration` skips this.

Options:

| Option | Effect |
|---|---|
| `--vm-cpus <n>` | VM CPUs |
| `--vm-memory <GiB>` | VM memory (at least 8). A session's agent gets up to 6 GiB; on an 8 GiB VM it gets about 5.25 GiB, and dependencies need more room |
| `--vm-disk <GiB>` | VM state disk |
| `--driver <name>` | `vfkit` (macOS) or `qemu` (Linux), the defaults; or `lima`, which [protects less](../explanation/security-model.md#the-vms-disks) |
| `--vfkit`, `--qemu`, `--limactl <path>` | The binary to use (default: on PATH) |
| `--skip-v2-migration` | Leave a v2 install for `sandbox migrate` |

With `vfkit` and `qemu` the VM's only network is `sandbox netd`, a part of the
host binary that runs beside the VM: it refuses every connection from the VM to
your machine's own addresses (loopback, LAN, the gateway), and the VM fails
closed if netd stops. `--driver lima` uses Lima's network instead, which cannot
block your machine's LAN address; use it only if the others don't work for you.

Behind a TLS-intercepting proxy? Run `sandbox setup-proxy-cert` before
installing; see [TLS-intercept proxies](tls-intercept-proxies.md).

## 4. Check the install

```bash
sandbox doctor
```

`doctor` checks the driver, netd, that the VM answers and its version, nested
virtualization in the VM (`/dev/kvm`, which Kata needs), that a canary sandbox
starts under each runtime (Kata and gVisor), sees a kernel that is not the VM's,
and reads a file through a mount, and that the VM cannot reach your machine.
Every line should say `ok`.

Sessions run under Kata by default. On macOS, Kata microVMs run nested inside
the sandbox VM, which makes agents slower to start and respond; gVisor is the
other runtime you can choose. [Kata or gVisor](runtimes.md) explains the
differences in use and in the security model.

## 5. Build the agent images

The agents' container images are built in the VM, from the network:

```bash
sandbox rebuild --agent base       # needed by all the others
sandbox rebuild --agent claude     # and codex, opencode, copilot, grok as you need them
```

See [Rebuilding images](rebuilding-images.md). Then
[sign the agents in](onboarding-agents.md) and start
[your first session](../tutorials/first-session.md).

## Running the VM

```bash
sandbox vm status    # the VM's state and image version (also: sandbox status)
sandbox vm stop      # stop it (sessions stop with it)
sandbox vm start     # start it again; also restarts netd if it died
sandbox vm shell     # a root shell in the VM, for debugging (recorded in ~/.sandbox/logs/vm-shell.log)
```

Any command that needs the VM tells you when it is stopped. The VM keeps its
state (workspace copies, agent history, the credential broker's store) across
stops; the broker's key is pushed again at every start.

## Building it yourself

To try a change, or to run what you built rather than what was released, build the
host binary (Go 1.27) and the image from the same commit:

```bash
(cd go && go build -o ~/bin/sandbox ./cmd/sandbox)
```

`bin/sandbox` in the checkout is v2's bash script, not v3. If the checkout's
`bin/` is on your PATH (v2's setup put it there), see [Upgrading from
v2](upgrading-from-v2.md#or-make-sandbox-the-v3-command-yourself).

### The appliance image

The image is built on Linux, as root, with mkosi v27.1
([image/README.md](../../image/README.md) lists the tools):

```bash
sudo image/build.sh 3.0.0-dev.1
# writes image/mkosi.output/sandbox-appliance.raw (and .qcow2 for --driver lima)
```

On a Mac, build it in a Linux Lima VM set up the same way (mkosi in
`/opt/mkosi`, Go in `/usr/local/go`). `image/build-in-lima.sh` copies the
repository's tracked files into the VM, builds, and copies the image back:

```bash
image/build-in-lima.sh <lima-vm-name> 3.0.0-dev.1 ~/sandbox-appliance.raw
```

The image is built for the build machine's architecture. A build takes a few
minutes to about 15. Install it, or put it into a VM you have:

```bash
sandbox install --dev-image ~/sandbox-appliance.raw
sandbox upgrade --image ~/sandbox-appliance.raw
```

Both warn that a development image's signature is not checked.

## Related

- [Uninstalling](uninstalling.md)
- [Updating the sandbox](updating-the-cli.md)
- [Platform requirements](../reference/platform-requirements.md)
