# Updating the sandbox

[← Documentation](../index.md)

v3 has two parts to update: the host binary and the appliance image. Each release publishes
both, signed, and `sandbox upgrade` installs the image that matches your host binary, keeping the
VM's state.

## Releases and their signatures

Every merge to `master` publishes a release `vX.Y.Z`:

- the host binary for macOS (arm64), Linux (amd64, arm64), and Windows (amd64), on the GitHub
  release, each with a Sigstore bundle (`.sigstore.json`) and a checksums file;
- the appliance image for amd64 and arm64 at `ghcr.io/samaritanark/agent-sandboxes-image:X.Y.Z`.

Everything is signed with keyless cosign by the release workflow
(`.github/workflows/release.yaml` on `master`), through GitHub's identity and Sigstore's
transparency log; the tag is signed with gitsign the same way. The host binary checks an image's
signature before it boots it, against that identity and Sigstore's trusted root, which it carries
(no network needed for the check). You can check a host binary yourself before running it:

```bash
cosign verify-blob sandbox-X.Y.Z-darwin-arm64 \
  --bundle sandbox-X.Y.Z-darwin-arm64.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/samaritanark/agent-sandboxes/.github/workflows/release.yaml@refs/heads/master
```

## The host binary

Download the new binary for your platform from the
[releases](https://github.com/samaritanark/agent-sandboxes/releases), check it as above, and
replace the old one (after an upgrade from v2 it is `~/.sandbox/bin/sandbox-<os>-<arch>`). A binary you built yourself reports itself as a development build.

The binary and the image check each other's control API version at every command. If they no
longer match, the command stops and says which side is older.

## The appliance image

With no sessions running:

```bash
sandbox upgrade
# ==> Downloading the sandbox appliance image ghcr.io/samaritanark/agent-sandboxes-image:X.Y.Z ...
# ==> Replacing the sandbox VM's system disk (its state disk is kept)...
# The sandbox VM is upgraded: image ... → X.Y.Z (control API 1). ...
```

`upgrade` fetches the image of your host binary's version for your machine's architecture,
checks its digest as it downloads and its signature before using it, and refuses anything else,
including a signed image of another version than the tag names.
`--image-ref <registry>/<repository>:<version>` takes it from elsewhere (an internal mirror of
the same artifact, for machines without access to ghcr.io), checked the same way.
`--image <path>` installs a development image you built (its signature is not checked).

The VM keeps everything that lives on its state disk: agent logins, built agent images and the
build cache, workspace copies, conversation history, agent homes, and session records. Only the
system disk (the image) is replaced, and the previous one is kept:

- If the new image does not boot and answer, or is older than the installed one, the previous
  system disk is put back automatically (pass `--allow-downgrade` to accept an older image).
  The installed version is recorded on your machine, so this works with the VM stopped too; for a
  VM installed before that record existed, `upgrade` asks the running VM, or warns that it cannot
  tell.
- `sandbox upgrade --rollback` puts the previous system disk back by hand.
- Each upgrade and roll-back is recorded in `~/.sandbox/logs/upgrades.log`.

A VM installed before 3.0.0-dev.30 keeps its state on its system disk, so it cannot be upgraded
this way: `upgrade` says so. Replace it once:

```bash
sandbox uninstall      # answer n to every question to keep your ~/.sandbox state
sandbox install
```

Replacing the VM loses what lives only in it: agent logins (onboard again), agent images
(`sandbox rebuild`), conversation history from tier 2 and 3, and the workspace copies (the next
`run` copies your repositories in again; review withheld changes with `sandbox sync review`
first). With `--driver lima` the VM has no state disk, so replacing it is the only way.

## Development builds

Building both yourself still works: build the host binary (`cd go && go build -o ~/bin/sandbox
./cmd/sandbox`) and an image ([Installing](installing.md#3-build-the-appliance-image)), then
`sandbox upgrade --image ~/sandbox-appliance.raw`. A development host binary has no release
version, so `sandbox upgrade` without `--image` or `--image-ref` says to pass one.

## Agent harnesses

The agents' CLIs (Claude Code, Codex, OpenCode) update when you rebuild their images; Claude
Code's and Codex's own updaters are turned off in sessions. See
[Rebuilding images](rebuilding-images.md).
