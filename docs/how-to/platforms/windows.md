# Windows

[← Documentation](../../index.md)

v3 runs on Windows 11 Pro or Enterprise as a Hyper-V VM (the `hyperv` driver). The sandbox VM
has no network adapter: its only network is a Hyper-V socket to `sandbox netd`, which keeps it
from reaching your machine, as on macOS and Linux. Kata's microVMs run inside it with Hyper-V's
nested virtualization.

This driver is new. It has been tested on one Windows 11 Pro machine (Intel, VBS on, Memory
Integrity off), not yet on AMD, with Memory Integrity on, or on a managed corporate machine; see
[spike S3](../../design/spikes/S3.md). v2 on Windows ran in WSL2; v3 does not use WSL to run
agents (the spike explains why), though WSL is a convenient place to build the image.

## Requirements

- Windows 11 **Pro or Enterprise** on x86_64 (Home has no Hyper-V), with virtualization (VT-x
  or AMD-V) on in the firmware.
- **Hyper-V** turned on (Windows Features, or in an administrator PowerShell
  `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All`), then a restart.
- An **administrator terminal for the first install**: it registers the VM's network service
  with Hyper-V (a registry key under HKLM). Day to day, your account needs to be an
  administrator or in the **Hyper-V Administrators** group.
- Windows' OpenSSH client (`C:\Windows\System32\OpenSSH\ssh.exe`, installed by default).
- [Git for Windows](https://git-scm.com/download/win) on your PATH: the sync of your
  repositories reads their git configuration with it.
- At least 4 CPUs and 8 GiB of memory to give the VM. The defaults take the host's CPUs less 2
  and its memory less 6 GiB; on a machine you also use for other things, pass smaller values.

## Install

1. Download `sandbox-X.Y.Z-windows-amd64.exe` from the
   [releases](https://github.com/samaritanark/agent-sandboxes/releases), compare
   `Get-FileHash` on it with the release's checksums file, and save it as `sandbox.exe` in a
   directory on your PATH (for example `%USERPROFILE%\bin`). It carries a Sigstore signature,
   not a Windows one, so SmartScreen may warn about it.
2. From an administrator terminal:

   ```powershell
   sandbox install --vm-cpus 4 --vm-memory 8
   sandbox doctor
   ```

To build both yourself instead: `go build -o %USERPROFILE%\bin\sandbox.exe .\cmd\sandbox` in
`go`, and an **amd64** image on Linux ([Installing](../installing.md#the-appliance-image); WSL2
Ubuntu 24.04 works), installed with `--dev-image C:\path\to\sandbox-appliance.raw`.

`install` converts the raw image to VHDX itself (no qemu-img), creates the Hyper-V VM
`sandbox-<id>` with its system, state, and seed disks in `%USERPROFILE%\.sandbox\vm\hyperv`, and
makes `%USERPROFILE%\.sandbox\vm` readable by your account (and SYSTEM, for Hyper-V) only.

## Day to day

The commands are the same as on macOS and Linux. Tested on Windows so far: `install`, `doctor`,
`version`, `vm stop` and `vm start`, `upgrade --image`, `upgrade --rollback`, and `uninstall`; a
full `sandbox run` session has not been run on Windows yet (the canary sandboxes `doctor` starts
have). Some differences:

- **Signing out** of Windows is expected to end `sandbox netd`, a process of your session, and
  with it the VM's network (not yet tested); run `sandbox vm start` after signing in again. The
  VM does not start with Windows.
- **The broker key** is kept in Windows Credential Manager, which a remote SSH logon made with a
  key cannot use ("A specified logon session does not exist"). Run `sandbox` from a desktop
  session.
- **Hyper-V Manager** shows the VM; do not change its settings or attach a network adapter there.
  Its console log is `%USERPROFILE%\.sandbox\vm\hyperv\console.log`, and netd's is `netd.log`
  beside it.

## Turning it off again

`sandbox uninstall` removes the VM and its disks. Hyper-V stays on until you turn it off (Windows
Features, or `Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All`, then a
restart), which matters on a machine where Hyper-V affects games or other hypervisors. The
network service's registry key (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\
Virtualization\GuestCommunicationServices\73627831-facb-11e6-bd58-64006a7986d3`) is left in
place; it does nothing without the VM.
