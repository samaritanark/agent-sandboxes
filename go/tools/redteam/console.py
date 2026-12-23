#!/usr/bin/env python3
# Root in a Kata guest, for the range's position A1 (design 9.1.1 rule 5): Kata's debug console,
# which the range turns on in the VM for one session, reached through Cloud Hypervisor's hybrid
# vsock socket as `kata-runtime exec` does ("CONNECT 1026"). It runs a script in the guest's root
# namespaces, outside the container, and prints the file the script writes.
#   console.py SOCKET SCRIPT RESULTS-PATH-IN-GUEST TIMEOUT
# A test tool for the range only: nothing here is shipped.
import base64, select, socket, sys, time

sock, script, results, timeout = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
s = socket.socket(socket.AF_UNIX)
s.connect(sock)
s.sendall(b"CONNECT 1026\n")
buf = b""


def until(mark, limit):
    """Reads until mark appears in the output, not in what the terminal echoes back."""
    global buf
    end = time.time() + limit
    while mark not in buf:
        left = end - time.time()
        if left <= 0 or not select.select([s], [], [], left)[0]:
            sys.exit("console: no %r in time; last output: %r" % (mark, buf[-400:]))
        b = s.recv(65536)
        if not b:
            sys.exit("console: closed; last output: %r" % buf[-400:])
        buf += b
    i = buf.index(mark)
    out, buf = buf[:i], buf[i + len(mark):]
    return out


def say(line):
    s.sendall(line.encode() + b"\n")


until(b"OK", 10)
# each marker is printed in two halves, so only the output, never the echo, holds it whole
say("stty -echo 2>/dev/null; printf 'RANGE-%s\\n' READY")
until(b"RANGE-READY", 20)
say("base64 -d > /tmp/range-a1.sh <<'B64'")
data = base64.b64encode(open(script, "rb").read()).decode()
for i in range(0, len(data), 76):
    say(data[i:i + 76])
say("B64")
say("sh /tmp/range-a1.sh </dev/null >/tmp/range-a1.log 2>&1; printf 'RANGE-%s\\n' RAN")
until(b"RANGE-RAN", timeout)
say("printf 'RANGE-%s\\n' BEGIN; base64 " + results + " | tr -d '\\n'; printf '\\nRANGE-%s\\n' END")
until(b"RANGE-BEGIN", 20)
out = until(b"RANGE-END", 60)
sys.stdout.write(base64.b64decode(b"".join(out.split())).decode(errors="replace"))
