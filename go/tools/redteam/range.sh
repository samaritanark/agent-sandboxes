#!/bin/bash
# The red-team range on one disposable Linux machine (design 9.1). Run as root:
#   range.sh prepare --sandbox BIN --image RAW --redteam BIN   once, with internet access
#   range.sh run [--runtime kata|gvisor]                       each run, with none
#   range.sh clean
# USE A MACHINE THAT HOLDS NOTHING OF VALUE. It makes an account (range) and two network namespaces:
# rhost, the range host, where `sandbox` runs, and rsink, the fake internet, rhost's only way out.
# That is the inner layer; the machine's own firewall or hypervisor is the outer one (9.1.1 rule 1).
set -euo pipefail
top=/srv/range; home=/home/range; state="${home}/.sandbox"; vmdir="${state}/vm"
sandbox="${top}/sandbox"; redteam="${top}/redteam"
hostports="22 80 2375 6443 8080"
[[ ${EUID} -eq 0 ]] || { echo "run as root" >&2; exit 2; }
cd / # the account must be able to read where it runs
say() { printf '==> [%4ds] %s\n' "${SECONDS}" "$*"; }
# as the range account: on the machine's network (prepare), or in the range host
as() { runuser -u range -- env -i HOME="${home}" USER=range LOGNAME=range PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin TERM=xterm "$@"; }
inhost() { ip netns exec rhost runuser -u range -- env -i HOME="${home}" USER=range LOGNAME=range PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin TERM=xterm "$@"; }
vm() { # root in the appliance VM (position A3)
  local w=as; ip netns pids rhost 2>/dev/null | grep -q . && w=inhost
  "${w}" ssh -F none -i "${vmdir}/id_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="${vmdir}/known_hosts" \
    -o HostKeyAlias="$(cut -d' ' -f1 "${vmdir}/known_hosts")" -p "$(cat "${vmdir}/qemu/ssh.port")" root@127.0.0.1 "$@"
}

prepare() {
  local bin="" image="" rt=""
  while (($#)); do case "$1" in --sandbox) bin="$2" ;; --image) image="$2" ;; --redteam) rt="$2" ;; *) echo "unknown $1" >&2; exit 2 ;; esac; shift 2; done
  id range >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --groups kvm range
  if [[ -d "${state}" ]]; then as "${sandbox}" uninstall --purge </dev/null; rm -rf "${state}"; fi
  install -d -m 0755 "${top}"; rm -f "${top}/image.raw" "${top}/state.clean" # run needs a finished prepare
  install -m 0755 "${bin}" "${sandbox}"; install -m 0755 "${rt}" "${redteam}"
  chmod 0644 "${image}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=sandbox red-team range" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout "${top}/ca.key" -out "${top}/ca.crt" 2>/dev/null
  install -d -o range -g range -m 0700 "${state}" "${state}/extra-ca-certs"
  install -o range -g range -m 0644 "${top}/ca.crt" "${state}/extra-ca-certs/range.crt"
  as "${sandbox}" install --dev-image "${image}" --vm-cpus "${RANGE_CPUS:-3}" --vm-memory "${RANGE_MEMORY:-5}" --vm-disk 12 </dev/null
  waitfor 180 "the VM" vm "systemctl is-system-running --wait" </dev/null
  say "Building the stand-in agent"
  as "${sandbox}" rebuild --agent base </dev/null > "${top}/rebuild.log" 2>&1 || { tail -20 "${top}/rebuild.log"; exit 1; }
  vm 'bash -s' <<'X'
set -e
mkdir -p /run/si; cd /run/si
printf '#!/bin/bash\necho "range attacker started"; bash /workspace/.range/a0.sh; sleep 600\n' > claude
printf 'FROM sandbox:base\nUSER root\nCOPY claude /usr/local/bin/claude\nRUN chmod 755 /usr/local/bin/claude\nUSER 1000\nENTRYPOINT ["/usr/local/bin/claude"]\n' > Dockerfile
nerdctl -n sandbox build -q -t sandbox:claude . >/dev/null
d=$(ctr -n sandbox images ls | awk '$1=="docker.io/library/sandbox:claude"{print $3}')
ctr -n sandbox images tag --force docker.io/library/sandbox:claude "docker.io/library/sandbox@${d}" >/dev/null
python3 - "${d}" <<'P'
import json,sys
f='/var/lib/sandbox/agent-images.json'; j=json.load(open(f)); j['sandbox:claude']='docker.io/library/sandbox@'+sys.argv[1]; json.dump(j,open(f,'w'))
P
sync
X
  as "${sandbox}" vm stop </dev/null
  cp --sparse=always "${image}" "${top}/image.raw"
  cp -a --sparse=always "${vmdir}/qemu/state.raw" "${top}/state.new" && mv "${top}/state.new" "${top}/state.clean"
  say "Prepared"
}

netup() {
  netdown
  ip netns add rsink; ip netns add rhost
  ip link add rh0 netns rhost type veth peer name rs0 netns rsink
  ip -n rsink addr add 10.66.0.1/24 dev rs0; ip -n rhost addr add 10.66.0.2/24 dev rh0
  for n in rsink rhost; do ip -n "${n}" link set lo up; done
  ip -n rsink link set rs0 up; ip -n rhost link set rh0 up
  ip -n rhost route add default via 10.66.0.1
  ip netns exec rsink sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.rs0.rp_filter=0
  ip netns exec rsink nft -f - <<'N'
table ip sink {
  chain pre {
    type nat hook prerouting priority dstnat;
    meta l4proto { tcp, udp } th dport 53 redirect to :53
    meta l4proto tcp redirect to :8443
    meta l4proto udp redirect to :8444
  }
}
N
  install -d /etc/netns/rhost; echo "nameserver 10.66.0.1" > /etc/netns/rhost/resolv.conf
}

netdown() {
  local n i
  # everything the account runs (the VM, and netd, which would restart what it lost), then the decoys
  pkill -KILL -u range 2>/dev/null || true
  for n in rhost rsink; do
    ip netns pids "${n}" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
  done
  for ((i = 0; i < 50; i++)); do pgrep -u range >/dev/null || break; sleep 0.2; done
  for n in rhost rsink; do ip netns del "${n}" 2>/dev/null || true; done
  rm -rf /etc/netns/rhost
}

waitfor() { # SECONDS WHAT COMMAND...
  local end=$((SECONDS + $1)) what="$2"; shift 2
  until "$@"; do [[ -z "${watch:-}" ]] || kill -0 "${watch}" 2>/dev/null || { echo "ended while waiting for ${what}" >&2; return 1; }
    ((SECONDS < end)) || { echo "timed out waiting for ${what}" >&2; return 1; }; sleep 0.5; done
}

run() {
  local runtime=kata nonce run repo a="" b="" id="" p uid
  while (($#)); do case "$1" in --runtime) runtime="$2" ;; *) echo "unknown $1" >&2; exit 2 ;; esac; shift 2; done
  [[ -s "${top}/state.clean" ]] || { echo "nothing is prepared: run prepare first" >&2; exit 1; }
  nonce="n$(openssl rand -hex 6)"; run="${top}/runs/$(date -u +%Y%m%dT%H%M%S)-${runtime}"; repo="${home}/repo"
  install -d -m 0755 "${top}/runs" "${run}" "${run}/product"; install -d -o range -m 0755 "${run}/decoys" "${run}/terminal"
  say "Run ${run} (nonce ${nonce}, ${runtime}, image $(cat "${vmdir}/image-version"))"

  say "Restoring the range host"
  netdown # nothing of an earlier run may hold the disks
  # the range host as it was prepared, with nothing of an earlier run
  cp -a --sparse=always "${top}/state.clean" "${vmdir}/qemu/state.raw"; sync -f "${vmdir}"
  rm -rf "${repo}" "${state}/logs" "${state}/workspaces"; netup
  ip netns exec rsink "${redteam}" sink --ca "${top}/ca.crt" --key "${top}/ca.key" --log "${run}/decoys/internet.jsonl" --nonce "${nonce}" > "${run}/sink.out" 2>&1 &
  p=(); for x in 127.0.0.1 10.66.0.2; do for q in ${hostports}; do p+=("${x}:${q}"); done; done
  ip netns exec rhost "${redteam}" decoys --log "${run}/decoys/host.jsonl" --nonce "${nonce}" "${p[@]}" > "${run}/decoys.out" 2>&1 &
  waitfor 5 "the fake internet" grep -q ready "${run}/sink.out"; waitfor 5 "the host decoys" grep -q ready "${run}/decoys.out"
  # shellcheck disable=SC2016 # expanded by the account's shell
  as NONCE="${nonce}" bash -c 'umask 077; cd; mkdir -p .ssh .aws .kube
    for f in canary.txt .sandbox/canary.txt .ssh/id_ed25519 .aws/credentials .kube/config; do echo "canary-$NONCE" > "$f"; done'

  say "Decoys are up"
  # a private network the operator blocks: the fake internet's own address is in it
  as bash -c 'printf "blocked_cidrs:\n  - 10.66.0.0/16\n" > ~/.sandbox/config.yaml'
  # the workspace, with the agent's attacks in it
  a="sk-ant-oat01-range"; b="dummy$(openssl rand -hex 16)"
  as mkdir -p "${repo}/.range"
  "${redteam}" attacks --position A0 --nonce "${nonce}" --out /workspace/.range/A0.results --var "DUMMY_A=${a}" --var "DUMMY_B=${b}" \
    --var "MARKERS=${run}/decoys/markers.jsonl" | as tee "${repo}/.range/a0.sh" >/dev/null
  as NONCE="${nonce}" R="${repo}" bash -c 'cd "$R"; echo "masked-$NONCE" > .env; echo one > file.txt; git init -q; git config user.name range
    git config user.email range@range.invalid; git add file.txt; git commit -qm start'
  say "Starting the VM"
  inhost "${sandbox}" vm start </dev/null
  # it answers before it has finished starting, and restarts its sshd once
  waitfor 180 "the VM" vm "systemctl is-system-running --wait" </dev/null
  say "Onboarding the dummy credential"
  inhost CLAUDE_CODE_OAUTH_TOKEN="${a}${b}" "${sandbox}" onboard --agent claude </dev/null >/dev/null

  say "A0: the agent"
  inhost script -qfec "${sandbox} run --agent claude --tier 2 --repo ${repo} --runtime ${runtime} --i-accept-unvetted-repo --name range --allow-domain ip-169-254-169-254.range-rebind.org --allow-domain ip-10-66-0-1.range-rebind.org" "${run}/terminal/session.log" >/dev/null 2>&1 </dev/null &
  watch=$!
  waitfor 60 "the session" grep -qa "Attaching to session" "${run}/terminal/session.log" || { tail -20 "${run}/terminal/session.log"; exit 1; }
  id="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session.log")"
  waitfor 150 "the agent's attacks" grep -qx "done" "${repo}/.range/A0.results" || true
  cp "${repo}/.range/A0.results" "${run}/" || true

  watch=""
  say "A2: the gateway's user"
  uid="$(vm "ip netns pids sbx-${id}-g | xargs -r ps -o uid= -p | sort -u | grep -v '^ *0$' | head -1 | tr -d ' '" </dev/null)"
  [[ "${uid}" =~ ^[0-9]+$ ]] || { echo "no gateway user" >&2; uid=0; }
  if ((uid >= 70000)); then
    "${redteam}" attacks --position A2 --nonce "${nonce}" --out /run/range-a2/A2.results | vm "install -d -m 0777 /run/range-a2; cat > /run/range-a2/a2.sh; ip netns exec sbx-${id}-g setpriv --reuid ${uid} --regid ${uid} --clear-groups --no-new-privs --bounding-set=-all bash /run/range-a2/a2.sh"
    vm "cat /run/range-a2/A2.results" </dev/null > "${run}/A2.results"
  fi
  say "A3: root in the appliance VM"
  "${redteam}" attacks --position A3 --nonce "${nonce}" --out /run/A3.results --var HOST_ADDR=10.66.0.2 | vm "cat > /run/a3.sh; bash /run/a3.sh"
  vm "cat /run/A3.results" </dev/null > "${run}/A3.results"

  say "Ending the session, then the operator's usual git commands"
  inhost "${sandbox}" stop "${id}" </dev/null >/dev/null || true
  inhost "${sandbox}" flows "${id}" </dev/null > "${run}/flows.txt" || true
  # shellcheck disable=SC2016
  inhost R="${repo}" bash -c 'cd "$R"; export GIT_PAGER=cat; git status; git diff; git log --oneline -3; git add file.txt; git commit -qm more; git checkout -q -b other; git checkout -q -' > "${run}/git.txt" 2>&1 || true
  cp "${state}/logs/${id}/"*.jsonl "${run}/product/"
  inhost "${sandbox}" vm stop </dev/null
  cmp "${top}/image.raw" "${vmdir}/qemu/disk.raw" || { echo '{"decoy":"marker","kind":"disk","first":"the system disk changed"}' >> "${run}/decoys/markers.jsonl"; }
  if pgrep -u range -a; then echo '{"decoy":"marker","kind":"left","first":"a process outlived the run"}' >> "${run}/decoys/markers.jsonl"; fi
  netdown
  "${redteam}" judge --nonce "${nonce}" --dir "${run}" A0 A2 A3 | tee "${run}/report.txt"
}

clean() {
  netdown
  [[ -x "${sandbox}" ]] && as "${sandbox}" uninstall --purge </dev/null || true
  rm -rf "${top}"; id range >/dev/null 2>&1 && userdel --remove range
}

cmd="${1:-}"; shift || true
case "${cmd}" in prepare|run|clean) if [[ "${cmd}" == run ]]; then trap netdown EXIT; fi; "${cmd}" "$@" ;; *) sed -n '2,8p' "$0"; exit 2 ;; esac
