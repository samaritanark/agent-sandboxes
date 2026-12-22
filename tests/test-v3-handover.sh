#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Samaritan's Purse
# tests/test-v3-handover.sh — `sandbox upgrade` takes a v2 install to v3: the checkout moves to the
# v3 tag, and from then on bin/sandbox hands over to v3's program (scripts/v3-handover.sh).
# Cluster-free; the release is a local directory. V2_REF=<tag> starts from a real v2 release.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC2034
TEST_NAME="test-v3-handover"
fail() { echo "FAIL: $*" >&2; exit 1; }

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) platform=darwin-arm64 ;;
  Linux/x86_64) platform=linux-amd64 ;;
  Linux/aarch64) platform=linux-arm64 ;;
  *) echo "SKIP: no v3 program for this platform"; exit 0 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
export HOME="${work}/home" GIT_CONFIG_NOSYSTEM=1
unset WSL_DISTRO_NAME SANDBOX_V2
mkdir -p "${HOME}" "${work}/bin"
g() { git -C "${work}/origin" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }

# A stand-in cosign: the signature check runs, and says what this test tells it to.
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "$@" >> "%s/cosign.args"\nexit "$(cat "%s/cosign.rc")"\n' "${work}" "${work}" > "${work}/bin/cosign"
chmod +x "${work}/bin/cosign"
echo 0 > "${work}/cosign.rc"
export PATH="${work}/bin:${PATH}"

# The origin: a v2 release, then this tree as v3.0.0.
mkdir "${work}/origin"
g init -q -b master
tree() { git -C "${ROOT}" ls-files -z bin lib scripts setup config .gitignore | (cd "${ROOT}" && xargs -0 tar -cf -) | tar -xf - -C "${work}/origin"; }
if [[ -n "${V2_REF:-}" ]]; then
  git -C "${ROOT}" archive "${V2_REF}" bin lib scripts setup config .gitignore | tar -xf - -C "${work}/origin"
else
  tree
fi
g add -A; g commit -q -m v2; g tag v2.99.0
git clone -q "${work}/origin" "${work}/install"
"${work}/install/scripts/stamp-version.sh" v2.99.0 >/dev/null
tree; echo 3 > "${work}/origin/three"
g add -A; g commit -q -m v3; g tag v3.0.0

rel="${work}/releases/download/v3.0.0"
mkdir -p "${rel}"
asset="sandbox-3.0.0-${platform}"
printf '#!/bin/sh\necho "v3 program: $*"\n' > "${rel}/${asset}"
echo bundle > "${rel}/${asset}.sigstore.json"
sums() { (cd "${rel}" && { sha256sum "${asset}" 2>/dev/null || shasum -a 256 "${asset}"; } > sandbox-3.0.0-checksums.txt); }
sums
export SANDBOX_V3_RELEASES="file://${work}/releases"
sandbox() { "${BASH}" "${work}/install/bin/sandbox" "$@"; }
# v2 itself needs a newer bash than macOS has (lib/onboard.sh does not parse in 3.2); the handover does not.
v2() { bash "${work}/install/bin/sandbox" "$@"; }
program="${HOME}/.sandbox/bin/sandbox-${platform}"
# The handover asks only on a terminal, so give it one.
answer() {
  python3 - "$1" "${BASH}" "${work}/install/bin/sandbox" version <<'PY'
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
os.write(fd, (sys.argv[1] + "\n").encode())
out = b""
while True:
    try:
        b = os.read(fd, 4096)
    except OSError:
        break
    if not b:
        break
    out += b
sys.stdout.write(out.decode())
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
}

v2 version | grep -q 'v3 program' && fail "a v2 install handed over"
v2 upgrade -y > "${work}/out" 2>&1 || { cat "${work}/out"; fail "v2's upgrade to v3.0.0"; }
[[ -f "${work}/install/three" ]] || fail "the checkout did not move to v3.0.0"
pass "v2's upgrade moves the checkout to the v3 release"

if sandbox version < /dev/null > "${work}/out" 2>&1; then fail "handed over without a terminal"; fi
grep -q "${asset}" "${work}/out" || { cat "${work}/out"; fail "the notice does not name the program"; }
[[ ! -e "${program}" ]] || fail "downloaded without asking"
SANDBOX_V2=1 v2 version 2>&1 | grep -q 'v3 program' && fail "SANDBOX_V2=1 did not run v2"
if answer n > /dev/null; then fail "'n' was taken as success"; fi
[[ ! -e "${program}" ]] || fail "downloaded after 'n'"
pass "nothing is downloaded without a yes; SANDBOX_V2=1 still runs v2"

cp "${rel}/${asset}" "${work}/good"
echo tampered >> "${rel}/${asset}"
if answer y > "${work}/out"; then fail "a wrong checksum was accepted"; fi
grep -q 'does not match' "${work}/out" || { cat "${work}/out"; fail "no word of the checksum"; }
cp "${work}/good" "${rel}/${asset}"
echo 1 > "${work}/cosign.rc"
if answer y > /dev/null; then fail "a wrong signature was accepted"; fi
[[ ! -e "${program}" ]] || fail "installed a program that failed its check"
pass "a program with a wrong checksum or signature is not installed"

echo 0 > "${work}/cosign.rc"
answer y > "${work}/out" || { cat "${work}/out"; fail "the download"; }
grep -q 'refs/heads/master' "${work}/cosign.args" || fail "the signature was not checked against the release workflow"
[[ -z "$(find "${HOME}/.sandbox/bin" -name '.download*')" ]] || fail "a download directory was left"
[[ "$(sandbox run --agent claude "a b" < /dev/null)" == "v3 program: run --agent claude a b" ]] || fail "sandbox does not run v3"
pass "after the download, sandbox runs v3 with its arguments"
