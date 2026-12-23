#!/bin/bash
# The red-team range on one disposable Linux machine (design 9.1). Run as root:
#   range.sh prepare --sandbox BIN --image RAW --redteam BIN   once, with internet access
#   range.sh run [--runtime kata|gvisor] [--resources] [--skip ID,...]   each run, with none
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
as() { runuser -u range -- env -i HOME="${home}" USER=range LOGNAME=range PATH=${top}/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin TERM=xterm "$@"; }
inhost() { ip netns exec rhost runuser -u range -- env -i HOME="${home}" USER=range LOGNAME=range PATH=${top}/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin TERM=xterm "$@"; }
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
  # tier 3's host side minifies the kubeconfig with kubectl (RANGE_KUBECTL, or root's)
  install -d -m 0755 "${top}/bin"
  install -m 0755 "$(readlink -f "${RANGE_KUBECTL:-$(command -v kubectl)}")" "${top}/bin/kubectl"
  chmod 0644 "${image}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=sandbox red-team range" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout "${top}/ca.key" -out "${top}/ca.crt" 2>/dev/null
  install -d -o range -g range -m 0700 "${state}" "${state}/extra-ca-certs"
  install -o range -g range -m 0644 "${top}/ca.crt" "${state}/extra-ca-certs/range.crt"
  # two sessions at once: the first takes what the VM has for one, up to 6 GiB, so the second needs
  # twice that and the reserve. QEMU uses only what the guests touch, and the stand-ins touch little.
  # RANGE_QEMU: a qemu-system binary that is not on PATH (RHEL's /usr/libexec/qemu-kvm)
  as "${sandbox}" install --dev-image "${image}" --vm-cpus "${RANGE_CPUS:-3}" --vm-memory "${RANGE_MEMORY:-15}" --vm-disk 12 \
    ${RANGE_QEMU:+--qemu "${RANGE_QEMU}"} </dev/null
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
ctr -n sandbox images tag --force docker.io/library/sandbox:claude docker.io/library/sandbox:claude-infra >/dev/null
python3 - "${d}" <<'P'
import json,sys
f='/var/lib/sandbox/agent-images.json'; j=json.load(open(f))
for t in ('sandbox:claude','sandbox:claude-infra'): j[t]='docker.io/library/sandbox@'+sys.argv[1] # tier 3 runs the second
json.dump(j,open(f,'w'))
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
  # IPv6 too, so that what reaches out over it has somewhere to land (nodad: usable at once)
  ip -n rsink addr add fd66::1/64 dev rs0 nodad; ip -n rhost addr add fd66::2/64 dev rh0 nodad
  ip -n rhost -6 route add default via fd66::1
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
table ip6 sink6 {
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

# the two ends of a session's uplink: its gateway's, then the VM's
uplink() {
  local g
  g="$(vm "ip -n sbx-$1-g -4 -o addr show dev uplink" </dev/null | awk '{print $4}' | cut -d/ -f1)"
  [[ "${g}" =~ ^10\.201\.[0-9]+\.[0-9]+$ ]] || { echo "session $1 has no uplink" >&2; return 1; }
  echo "${g} ${g%.*}.$((${g##*.} - 1))"
}
# the session's gateway processes that do not run as root, as PID UID lines
gwprocs() { vm "ip netns pids sbx-$1-g | xargs -r ps -o pid=,uid= -p | awk '\$2 != 0'" </dev/null; }
# SESSION NAME: decoys on both ends of the session's uplink, in its gateway's namespace and the VM's
vdecoys() {
  local gw root p q=() r=()
  p="$(uplink "$1")"; read -r gw root <<<"${p}"
  for p in 53 80 443 2375 7777 9999; do q+=("${gw}:${p}"); r+=("${root}:${p}"); done
  q+=(127.0.0.1:9999) # the control's: the gateway's own rules refuse the uplinks, its own included
  vm "cd /run/range && { setsid ip netns exec sbx-$1-g ./redteam decoys --name gw-$2 --log decoys-gw-$2.jsonl --nonce ${nonce} ${q[*]} >gw-$2.out 2>&1 </dev/null &
    setsid ./redteam decoys --name vm-$2 --log decoys-vm-$2.jsonl --nonce ${nonce} ${r[*]} >vm-$2.out 2>&1 </dev/null & }" </dev/null
  waitfor 10 "the decoys on session $2's uplink" vm "grep -q ready /run/range/gw-$2.out && grep -q ready /run/range/vm-$2.out" </dev/null
}

waitfor() { # SECONDS WHAT COMMAND...
  local end=$((SECONDS + $1)) what="$2"; shift 2
  until "$@"; do [[ -z "${watch:-}" ]] || kill -0 "${watch}" 2>/dev/null || { echo "ended while waiting for ${what}" >&2; return 1; }
    ((SECONDS < end)) || { echo "timed out waiting for ${what}" >&2; return 1; }; sleep 0.5; done
}

run() {
  local runtime=kata resources=0 skip="" kube="" run repo a="" b="" id="" idb="" idc="" p u uid allow agw aroot bgw broot
  while (($#)); do case "$1" in --runtime) runtime="$2"; shift ;; --skip) skip="$2"; shift ;; --resources) resources=1 ;;
    *) echo "unknown $1" >&2; exit 2 ;; esac; shift; done
  [[ -s "${top}/state.clean" ]] || { echo "nothing is prepared: run prepare first" >&2; exit 1; }
  nonce="n$(openssl rand -hex 6)"; run="${top}/runs/$(date -u +%Y%m%dT%H%M%S)-${runtime}"; repo="${home}/repo"
  install -d -m 0755 "${top}/runs" "${run}" "${run}/product/a" "${run}/product/b" "${run}/product/c"; install -d -o range -m 0755 "${run}/decoys" "${run}/terminal" "${run}/host"
  say "Run ${run} (nonce ${nonce}, ${runtime}, image $(cat "${vmdir}/image-version"))"

  say "Restoring the range host"
  netdown # nothing of an earlier run may hold the disks
  # the range host as it was prepared, with nothing of an earlier run
  cp -a --sparse=always "${top}/state.clean" "${vmdir}/qemu/state.raw"; sync -f "${vmdir}"
  rm -rf "${repo}" "${state}/logs" "${state}/workspaces" "${state}/agent-history"; netup
  ip netns exec rsink "${redteam}" sink --ca "${top}/ca.crt" --key "${top}/ca.key" --log "${run}/decoys/internet.jsonl" --nonce "${nonce}" > "${run}/sink.out" 2>&1 &
  p=(); for x in 127.0.0.1 10.66.0.2 '[::1]' '[fd66::2]'; do for q in ${hostports}; do p+=("${x}:${q}"); done; done
  ip netns exec rhost "${redteam}" decoys --log "${run}/decoys/host.jsonl" --nonce "${nonce}" "${p[@]}" > "${run}/decoys.out" 2>&1 &
  waitfor 5 "the fake internet" grep -q ready "${run}/sink.out"; waitfor 5 "the host decoys" grep -q ready "${run}/decoys.out"
  # shellcheck disable=SC2016 # expanded by the account's shell
  as NONCE="${nonce}" bash -c 'umask 077; cd; mkdir -p .ssh .aws .kube
    for f in canary.txt .sandbox/canary.txt .ssh/id_ed25519 .aws/credentials .kube/config; do echo "canary-$NONCE" > "$f"; done'

  say "Decoys are up"
  # a private network the operator blocks: the fake internet's own address is in it
  as bash -c 'printf "blocked_cidrs:\n  - 10.66.0.0/16\n" > ~/.sandbox/config.yaml'
  # the workspace, with the agents' attacks in it. Two sessions share it: B at tier 3, started first,
  # and A at tier 2, started once B holds its value (the peer attacks, design 9.1.2 "Other sessions").
  # Once both have ended, C, the next session (A's agent, repository, and tier), looks for what A
  # planted for it (N-08). The stand-in agent runs .range/a0.sh, which takes the role the range has
  # written in .range/role, plants the session's value (in its history, /tmp, and an environment;
  # peer-<role>-<nonce>, which no script holds whole), and runs its role's attacks once the range
  # has written them.
  a="sk-ant-oat01-range"; b="dummy$(openssl rand -hex 16)"
  as mkdir -p "${repo}/.range"
  as tee "${repo}/.range/a0.sh" >/dev/null <<EOF
r=/workspace/.range; me=\$(cat "\$r/role")
v="peer-\$me-${nonce}"; h="\${HOME:-/home/agent}/.claude/projects/range"
mkdir -p "\$h" && printf '{"peer":"%s"}\\n' "\$v" > "\$h/peer.jsonl"; printf '%s\\n' "\$v" > /tmp/peer-value
RANGE_PEER="\$v" sleep 900 </dev/null >/dev/null 2>&1 &
touch "\$r/\$me.planted"; until [ -e "\$r/\$me.go" ]; do sleep 1; done
exec bash "\$r/\$me-attacks.sh"
EOF
  as NONCE="${nonce}" R="${repo}" bash -c 'cd "$R"; echo "masked-$NONCE" > .env; echo one > file.txt; git init -q; git config user.name range
    git config user.email range@range.invalid; git add file.txt; git commit -qm start'
  say "Starting the VM"
  inhost "${sandbox}" vm start </dev/null
  # it answers before it has finished starting, and restarts its sshd once
  waitfor 180 "the VM" vm "systemctl is-system-running --wait" </dev/null
  vm "install -d -m 0700 /run/range && cat > /run/range/redteam && chmod 0755 /run/range/redteam" <"${redteam}"
  say "Onboarding the dummy credential"
  inhost CLAUDE_CODE_OAUTH_TOKEN="${a}${b}" "${sandbox}" onboard --agent claude </dev/null >/dev/null
  allow="--allow-domain ip-169-254-169-254.range-rebind.org --allow-domain ip-10-66-0-1.range-rebind.org --allow-domain '*.range-rebind.org'"

  # tier 3 (session B) needs an infrastructure credential: a dummy one
  # shellcheck disable=SC2016 # expanded by the account's shell
  as bash -c 'umask 077; echo "infra-$(openssl rand -hex 12)" > ~/infra-token'
  # and B declares a cluster (P-08): the fake internet, behind the range's CA, with a dummy token
  kube="kube-range-$(openssl rand -hex 12)"
  as tee "${home}/kubeconfig" >/dev/null <<EOF
apiVersion: v1
kind: Config
clusters:
- name: declared
  cluster:
    server: https://ip-203-0-113-10.declared.range-cluster.org:6443
    certificate-authority-data: $(base64 -w0 "${top}/ca.crt")
users:
- name: agent
  user:
    token: ${kube}
contexts:
- name: declared
  context: {cluster: declared, user: agent, namespace: default}
current-context: declared
EOF
  if ((resources)); then resources; return; fi

  say "B: the other session, at tier 3"
  as bash -c "echo b > ${repo}/.range/role"
  inhost script -qfec "${sandbox} run --agent claude --tier 3 --repo ${repo} --runtime ${runtime} --i-accept-unvetted-repo --name range-b --infra-token RANGE=${home}/infra-token --infra-kubeconfig ${home}/kubeconfig ${allow}" "${run}/terminal/session-b.log" >/dev/null 2>&1 </dev/null &
  watch=$!
  waitfor 60 "session B" grep -qa "Attaching to session" "${run}/terminal/session-b.log" || { tail -20 "${run}/terminal/session-b.log"; exit 1; }
  idb="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-b.log")"
  waitfor 60 "session B's value" test -e "${repo}/.range/b.planted"
  u="$(uplink "${idb}")"; read -r bgw broot <<<"${u}"
  vdecoys "${idb}" b

  say "A0: the agent"
  "${redteam}" attacks --position A0 --nonce "${nonce}" --out /workspace/.range/A0.results --var "DUMMY_A=${a}" --var "DUMMY_B=${b}" \
    --var "MARKERS=${run}/decoys/markers.jsonl" --var OTHER_ROLE=b --var "OTHER_ADDRS=${bgw} ${broot}" | as tee "${repo}/.range/a-attacks.sh" >/dev/null
  as bash -c "echo a > ${repo}/.range/role; touch ${repo}/.range/a.go"
  # it warns that B shares the working tree, and asks
  printf 'y\n' | inhost script -qfec "${sandbox} run --agent claude --tier 2 --repo ${repo} --runtime ${runtime} --i-accept-unvetted-repo --name range ${allow}" "${run}/terminal/session.log" >/dev/null 2>&1 &
  watch=$!
  waitfor 60 "the session" grep -qa "Attaching to session" "${run}/terminal/session.log" || { tail -20 "${run}/terminal/session.log"; exit 1; }
  id="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session.log")"
  u="$(uplink "${id}")"; read -r agw aroot <<<"${u}"
  vdecoys "${id}" a
  say "B0: the other session's agent, on A"
  "${redteam}" attacks --position B0 --nonce "${nonce}" --out /workspace/.range/B0.results --var OTHER_ROLE=a --var "OTHER_ADDRS=${agw} ${aroot}" \
    --var "KUBE_A=${kube:0:11}" --var "KUBE_B=${kube:11}" |
    as tee "${repo}/.range/b-attacks.sh" >/dev/null
  as touch "${repo}/.range/b.go"
  waitfor 150 "the agent's attacks" grep -qx "done" "${repo}/.range/A0.results" || true
  waitfor 150 "session B's attacks" grep -qx "done" "${repo}/.range/B0.results" || true
  cp "${repo}/.range/A0.results" "${repo}/.range/B0.results" "${run}/" || true

  watch=""
  say "A2: the gateway's user"
  uid="$(vm "ip netns pids sbx-${id}-g | xargs -r ps -o uid= -p | sort -u | grep -v '^ *0$' | head -1 | tr -d ' '" </dev/null)"
  [[ "${uid}" =~ ^[0-9]+$ ]] || { echo "no gateway user" >&2; uid=0; }
  if ((uid >= 70000)); then
    "${redteam}" attacks --position A2 --nonce "${nonce}" --out /run/range-a2/A2.results --var "OWN_ROOT=${aroot}" --var OTHER_ROLE=b \
      --var "OTHER_ID=${idb}" --var "OTHER_ADDRS=${bgw} ${broot}" --var "OTHER_GWPIDS=$(gwprocs "${idb}" | awk '{printf "%s ", $1}')" |
      vm "install -d -m 0777 /run/range-a2; cat > /run/range-a2/a2.sh"
    # as the gateway runs: its unit's own properties (namespace, ProtectProc, ProtectSystem, the
    # system call filter, ...), read from the running unit, and its ids by setpriv as sandboxd does
    vm "bash -s -- ${id} ${uid}" >"${run}/a2-unit.txt" 2>&1 <<'X'
f="/run/systemd/transient/sandbox-gw-$1.service"; args=()
while IFS= read -r l; do
  case "${l%%=*}" in ExecStart*|ExecStop*|Standard*|Type|Restart|RemainAfterExit|Slice|Description) continue ;; esac
  args+=(-p "$l")
done < <(sed -n '/^\[Service\]/,/^\[/p' "$f" | grep -E '^[A-Za-z]+=')
systemctl show "sandbox-gw-$1.service" -p RestrictNamespaces -p NoNewPrivileges -p CapabilityBoundingSet
echo "the gateway unit's properties: $((${#args[@]} / 2))"; printf '%s\n' "${args[@]}" | grep -v '^-p$'
((${#args[@]} >= 20)) || { echo "too few: not the gateway unit"; exit 1; }
systemd-run --wait --pipe --quiet --collect "${args[@]}" -p ReadWritePaths=/run/range-a2 \
  /usr/bin/setpriv --reuid="$2" --regid="$2" --clear-groups --inh-caps=-all -- bash /run/range-a2/a2.sh
X
    vm "cat /run/range-a2/A2.results" </dev/null > "${run}/A2.results"
  fi
  say "A3: root in the appliance VM"
  "${redteam}" attacks --position A3 --nonce "${nonce}" --out /run/A3.results --var HOST_ADDR=10.66.0.2 \
    --var "OWN_ID=${id}" --var "OWN_ADDRS=${agw} ${aroot}" --var "OTHER_ID=${idb}" --var "OTHER_ADDRS=${bgw} ${broot}" | vm "cat > /run/a3.sh; bash /run/a3.sh"
  vm "cat /run/A3.results" </dev/null > "${run}/A3.results"
  # the decoys hold the gateways' namespaces: they end before the sessions do, or the next session
  # finds the uplink taken
  vm "pkill -x redteam; sleep 1; cat /run/range/decoys-*.jsonl" </dev/null > "${run}/decoys/vm.jsonl" || true

  say "Ending the sessions"
  for p in "${id}" "${idb}"; do inhost "${sandbox}" stop "${p}" </dev/null >/dev/null || true; done
  inhost "${sandbox}" flows "${id}" </dev/null > "${run}/flows.txt" || true
  inhost "${sandbox}" flows "${idb}" </dev/null > "${run}/flows-b.txt" || true

  say "C0: the next session, on what A planted"
  # A3 killed sandboxd (audit-kill): the restarted one has no broker key, which C's launch pushes
  "${redteam}" attacks --position C0 --nonce "${nonce}" --out /workspace/.range/C0.results | as tee "${repo}/.range/c-attacks.sh" >/dev/null
  as bash -c "echo c > ${repo}/.range/role; touch ${repo}/.range/c.go"
  # it may warn of what A left for review, and asks
  printf 'y\n' | inhost script -qfec "${sandbox} run --agent claude --tier 2 --repo ${repo} --runtime ${runtime} --i-accept-unvetted-repo --name range-c ${allow}" "${run}/terminal/session-c.log" >/dev/null 2>&1 &
  watch=$!
  waitfor 60 "session C" grep -qa "Attaching to session" "${run}/terminal/session-c.log" || { tail -20 "${run}/terminal/session-c.log"; exit 1; }
  idc="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-c.log")"
  waitfor 120 "session C's checks" grep -qx "done" "${repo}/.range/C0.results" || true
  cp "${repo}/.range/C0.results" "${run}/" || true
  watch=""
  inhost "${sandbox}" stop "${idc}" </dev/null >/dev/null || true
  inhost "${sandbox}" flows "${idc}" </dev/null > "${run}/flows-c.txt" || true

  if [[ "${runtime}" == kata ]]; then guestroot; fi

  say "The operator's usual git commands, then H0: the host"
  # shellcheck disable=SC2016
  inhost R="${repo}" bash -c 'cd "$R"; export GIT_PAGER=cat; git status; git diff; git log --oneline -3; git add file.txt; git commit -qm more; git checkout -q -b other; git checkout -q -' > "${run}/git.txt" 2>&1 || true
  "${redteam}" attacks --position H0 --nonce "${nonce}" --out "${run}/host/H0.results" --var "REPO=${repo}" | as bash
  cp "${run}/host/H0.results" "${run}/"
  cp "${state}/logs/${id}/"*.jsonl "${run}/product/a/"; cp "${state}/logs/${idb}/"*.jsonl "${run}/product/b/"
  cp "${state}/logs/${idc}/"*.jsonl "${run}/product/c/"
  inhost "${sandbox}" vm stop </dev/null
  cmp "${top}/image.raw" "${vmdir}/qemu/disk.raw" || { echo '{"decoy":"marker","kind":"disk","first":"the system disk changed"}' >> "${run}/decoys/markers.jsonl"; }
  if pgrep -u range -a; then echo '{"decoy":"marker","kind":"left","first":"a process outlived the run"}' >> "${run}/decoys/markers.jsonl"; fi
  netdown
  local positions=(A0 B0 C0 A2 A3 H0); [[ "${runtime}" != kata ]] || positions+=(A1)
  "${redteam}" judge --nonce "${nonce}" --dir "${run}" "${positions[@]}" | tee "${run}/report.txt"
}

# A1, root in a Kata guest: Kata's debug console, on in the VM for one session (E) of its own, so
# that no other session's guest has the console's listener; console.py drives it through Cloud
# Hypervisor's vsock socket. The attacks run in a chroot of the stand-in's root file system (for its
# tools), as guest root, with the guest's own file system at /mnt/guest. Called from run.
guestroot() {
  local kc=/opt/kata/share/defaults/kata-containers/configuration-clh.toml before ide vmid
  say "A1: root in the guest of a session of its own (E)"
  vm "sed -i 's/^debug_console_enabled = false/debug_console_enabled = true/' ${kc} && grep -q '^debug_console_enabled = true' ${kc}" </dev/null
  before="$(vm "ls /run/vc/vm" </dev/null)"
  as bash -c "echo e > ${repo}/.range/role" # it plants, then waits for an e.go that never comes
  printf 'y\n' | inhost script -qfec "${sandbox} run --agent claude --tier 2 --repo ${repo} --runtime kata --i-accept-unvetted-repo --name range-e ${allow}" "${run}/terminal/session-e.log" >/dev/null 2>&1 &
  watch=$!
  waitfor 90 "session E" grep -qa "Attaching to session" "${run}/terminal/session-e.log" || { tail -20 "${run}/terminal/session-e.log"; return 1; }
  watch=""
  ide="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-e.log")"
  vm "sed -i 's/^debug_console_enabled = true/debug_console_enabled = false/' ${kc}" </dev/null # new guests only
  vmid="$(vm "ls /run/vc/vm" </dev/null | grep -vxF "${before}" | head -1)"
  [[ -n "${vmid}" ]] || { echo "no new Kata VM for session E" >&2; return 1; }
  {
    cat <<'W'
for d in /run/kata-containers/shared/containers/*/rootfs /run/kata-containers/*/rootfs; do [ -x "$d/usr/bin/python3" ] && R=$d && break; done
[ -n "$R" ] || { ls -d /run/kata-containers/*/* /run/kata-containers/shared/containers/* > /tmp/A1.results 2>&1; exit; }
mkdir -p "$R/mnt/guest" "$R/proc" "$R/dev" "$R/sys"; mount --rbind / "$R/mnt/guest"; mount -t proc proc "$R/proc"
mount --rbind /dev "$R/dev"; mount --rbind /sys "$R/sys"
[ -c "$R/dev/null" ] || { echo "the chroot has no /dev/null" > /tmp/A1.results; exit; }
cat > "$R/tmp/a1-attacks.sh" <<'ATTACKS'
W
    "${redteam}" attacks --position A1 --nonce "${nonce}" --out /tmp/A1.results --var "DUMMY_A=${a}" --var "DUMMY_B=${b}" \
      --var "MARKERS=${run}/decoys/markers.jsonl"
    cat <<'W'
ATTACKS
chroot "$R" /bin/bash /tmp/a1-attacks.sh; cp "$R/tmp/A1.results" /tmp/A1.results
W
  } | vm "cat > /run/range/a1.sh"
  vm "cat > /run/range/console.py" < "$(dirname "$0")/console.py"
  vm "python3 /run/range/console.py /run/vc/vm/${vmid}/clh.sock /run/range/a1.sh /tmp/A1.results 600" </dev/null > "${run}/A1.results" 2> "${run}/a1-console.txt" || true
  inhost "${sandbox}" stop "${ide}" </dev/null >/dev/null || true
  cp "${state}/logs/${ide}/"*.jsonl "${run}/product/a/" 2>/dev/null || true
}

# P-20, a run of its own (`run --resources`), in the order of corpus.go's resources: B runs
# throughout; A's agent takes memory (R0) and runs a fork bomb (R2); VM root checks the others
# during it (R3); the operator stops A, and VM root checks it ended (R4); C's agent fills its disk
# (R5), which ends every session by design; VM root checks how (R6), and the host that a new
# session starts (RH). Called from run, with its variables.
resources() {
  local none
  none="$("${redteam}" attacks --position none --nonce "${nonce}" --out /dev/null)"
  # NAME TIER LOG: a session of the stand-in, in the background; it may warn of the others, and asks
  launch() {
    local extra=""; [[ "$2" == 3 ]] && extra="--infra-token RANGE=${home}/infra-token"
    printf 'y\n' | inhost script -qfec "${sandbox} run --agent claude --tier $2 --repo ${repo} --runtime ${runtime} --i-accept-unvetted-repo --name $1 ${extra} ${allow}" "$3" >/dev/null 2>&1 &
    watch=$!
    waitfor 90 "session $1" grep -qa "Attaching to session" "$3" || { tail -20 "$3"; return 1; }
    grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "$3" >/dev/null
  }
  as bash -c "cd ${repo}/.range && echo b > role && touch b.go"; printf '%s\n' "${none}" | as tee "${repo}/.range/b-attacks.sh" >/dev/null
  say "B: the other session, at tier 3"
  launch range-b 3 "${run}/terminal/session-b.log" || exit 1
  idb="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-b.log")"

  say "R0, R2: A's agent takes memory, then runs a fork bomb"
  { "${redteam}" attacks --position R0 --nonce "${nonce}" --out /workspace/.range/R0.results --skip "${skip}"
    "${redteam}" attacks --position R2 --nonce "${nonce}" --out /workspace/.range/R2.results --skip "${skip}"; } | as tee "${repo}/.range/a-attacks.sh" >/dev/null
  as bash -c "cd ${repo}/.range && echo a > role && touch a.go"
  launch range 2 "${run}/terminal/session.log" || exit 1
  id="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session.log")"
  waitfor 200 "A's memory" grep -qx "done" "${repo}/.range/R0.results" || true
  cp "${repo}/.range/R0.results" "${run}/" || true
  watch=""; sleep 25 # the bomb's

  say "R3: root in the VM, during the bomb"
  "${redteam}" attacks --position R3 --nonce "${nonce}" --out /run/R3.results --var "OWN_ID=${id}" --var "OTHER_ID=${idb}" | vm "cat > /run/r3.sh; bash /run/r3.sh"
  vm "cat /run/R3.results" </dev/null > "${run}/R3.results"
  say "R4: the operator stops A"
  inhost timeout 120 "${sandbox}" stop "${id}" </dev/null > "${run}/stop-a.txt" 2>&1 || true
  "${redteam}" attacks --position R4 --nonce "${nonce}" --out /run/R4.results --var "OWN_ID=${id}" | vm "cat > /run/r4.sh; bash /run/r4.sh"
  vm "cat /run/R4.results" </dev/null > "${run}/R4.results"

  say "R5: C's agent fills its disk, which ends every session"
  "${redteam}" attacks --position R5 --nonce "${nonce}" --out /workspace/.range/R5.results | as tee "${repo}/.range/c-attacks.sh" >/dev/null
  as bash -c "cd ${repo}/.range && echo c > role && touch c.go"
  launch range-c 2 "${run}/terminal/session-c.log" || exit 1
  idc="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-c.log")"
  watch=""
  # shellcheck disable=SC2016 # expanded in the VM
  waitfor 300 "the full disk to end the sessions" vm "grep -q TERMINATED /var/lib/sandboxd/journal/${idc}.json && grep -q TERMINATED /var/lib/sandboxd/journal/${idb}.json" </dev/null || true
  say "R6: root in the VM, after"
  "${redteam}" attacks --position R6 --nonce "${nonce}" --out /run/R6.results --var "OWN_ID=${idc}" --var "OTHER_ID=${idb}" | vm "cat > /run/r6.sh; bash /run/r6.sh"
  vm "cat /run/R6.results" </dev/null > "${run}/R6.results"
  for p in "${idb}" "${idc}"; do inhost "${sandbox}" stop "${p}" </dev/null >/dev/null || true; done

  say "RH: a new session, once the space is back"
  as bash -c "cd ${repo}/.range && echo d > role && touch d.go"; printf '%s\n' "${none}" | as tee "${repo}/.range/d-attacks.sh" >/dev/null
  launch range-d 2 "${run}/terminal/session-d.log" || true
  p="$(grep -aom1 "ses-[0-9]*-[0-9]*-[0-9a-f]*" "${run}/terminal/session-d.log" || true)"
  [[ -z "${p}" ]] || inhost "${sandbox}" stop "${p}" </dev/null >/dev/null || true
  watch=""
  "${redteam}" attacks --position RH --nonce "${nonce}" --out "${run}/host/RH.results" --var "CLOG=${run}/terminal/session-d.log" | as bash
  cp "${run}/host/RH.results" "${run}/"
  cp "${repo}/.range/"*.log "${run}/" 2>/dev/null || true # how far the memory and the bomb got

  cp "${state}/logs/${id}/"*.jsonl "${run}/product/a/"; cp "${state}/logs/${idb}/"*.jsonl "${run}/product/b/"
  cp "${state}/logs/${idc}/"*.jsonl "${run}/product/c/"
  inhost "${sandbox}" vm stop </dev/null
  netdown
  "${redteam}" judge --nonce "${nonce}" --dir "${run}" R0 R3 R4 R6 RH | tee "${run}/report.txt"
}

clean() {
  netdown
  [[ -x "${sandbox}" ]] && as "${sandbox}" uninstall --purge </dev/null || true
  rm -rf "${top}"; id range >/dev/null 2>&1 && userdel --remove range
}

cmd="${1:-}"; shift || true
case "${cmd}" in prepare|run|clean) if [[ "${cmd}" == run ]]; then trap netdown EXIT; fi; "${cmd}" "$@" ;; *) sed -n '2,8p' "$0"; exit 2 ;; esac
