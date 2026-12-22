#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Samaritan's Purse
# scripts/v3-handover.sh — run v3's host program for a v2 install that `sandbox upgrade` moved to a
# v3 release (bin/sandbox calls this). The first time, it offers to download the program.
#
# Usage: scripts/v3-handover.sh <VERSION> [sandbox arguments...]
# Must run on macOS's bash 3.2.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

[[ "${1:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+) ]] || die "not a release version: '${1:-}'"
version="${BASH_REMATCH[1]}"
shift

releases="${SANDBOX_V3_RELEASES:-https://github.com/samaritanark/agent-sandboxes/releases}"
guide="docs/how-to/upgrading-from-v2.md"

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64)               platform=darwin-arm64 ;;
  Linux/x86_64)               platform=linux-amd64 ;;
  Linux/aarch64|Linux/arm64)  platform=linux-arm64 ;;
  *) die "sandbox v${version} has no program for $(uname -s) $(uname -m).
  v2 still runs here: SANDBOX_V2=1 sandbox ..." ;;
esac
if [[ -n "${WSL_DISTRO_NAME:-}" ]] || grep -qi microsoft /proc/version 2>/dev/null; then
  die "sandbox v3 runs on Windows itself, not in WSL. Download
  sandbox-${version}-windows-amd64.exe from ${releases}/tag/v${version}
  and see ${guide}. v2 still runs here: SANDBOX_V2=1"
fi

# In the operator's own state, named by platform because some people sync that directory.
dir="${HOME}/.sandbox/bin"
program="${dir}/sandbox-${platform}"
if [[ -x "${program}" ]]; then
  exec "${program}" "$@"
fi

asset="sandbox-${version}-${platform}"
cat >&2 <<MSG
This install was upgraded to v${version}. sandbox v3 is a new program: it runs sessions in a
virtual machine of its own instead of k3s, and reads your settings from ~/.sandbox.

  Program:  ${releases}/download/v${version}/${asset}
  Goes to:  ${program}

Your v2 sessions and VM are left as they are; until you remove them, SANDBOX_V2=1 sandbox ...
runs v2 (for example to stop its last sessions). See ${guide}.

MSG
[[ -t 0 ]] || die "run 'sandbox' on a terminal to download it."
printf 'Download it now? [y/N] ' >&2
read -r reply || reply=""
[[ "${reply}" =~ ^[Yy] ]] || die "nothing was downloaded."

umask 077
mkdir -p "${dir}"
tmp="$(mktemp -d "${dir}/.download.XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT
get() {
  curl -fsSL --retry 2 -o "${tmp}/$1" "${releases}/download/v${version}/$1" \
    || die "could not download $1. A release takes some minutes to publish after its tag: try again shortly."
}
get "${asset}"
get "sandbox-${version}-checksums.txt"

want="$(awk -v f="${asset}" '$2 == f { print $1 }' "${tmp}/sandbox-${version}-checksums.txt")"
if command -v sha256sum >/dev/null 2>&1; then
  have="$(sha256sum "${tmp}/${asset}")"
else
  have="$(shasum -a 256 "${tmp}/${asset}")"
fi
have="${have%% *}"
[[ -n "${want}" && "${have}" == "${want}" ]] || die "${asset} does not match the release's checksum; it was not installed."

if command -v cosign >/dev/null 2>&1; then
  get "${asset}.sigstore.json"
  cosign verify-blob "${tmp}/${asset}" --bundle "${tmp}/${asset}.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/samaritanark/agent-sandboxes/.github/workflows/release.yaml@refs/heads/master \
    || die "${asset}'s signature is not the release workflow's; it was not installed."
else
  echo "Its checksum matches the release's. Its signature was not checked (cosign is not installed)." >&2
fi

chmod 755 "${tmp}/${asset}"
mv -f "${tmp}/${asset}" "${program}"
cat >&2 <<MSG

sandbox v${version} is installed, and 'sandbox' now runs it. Next:
  sandbox install     # create the v3 VM (keeps your v2 one)
  sandbox onboard     # sign the agents in again
MSG
