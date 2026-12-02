package envoyconf

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"

	"github.com/samaritanark/agent-sandboxes/go/internal/gateway/authz"
	"github.com/samaritanark/agent-sandboxes/go/internal/sandboxd/netsetup"
)

// TestDirectEndToEnd is an allowlisted IP address for real: a gateway namespace with the session
// rules (netsetup.GatewayRules), an agent namespace on a veth link, Envoy and the connection check
// in the gateway namespace, and a plain TCP server that speaks first, as SSH does, on addresses
// standing in for hosts outside. The agent reaches an allowlisted address on a declared port and
// nothing else: not another address, not a blocked one the allowlist names anyway, not the direct
// listener itself (ENVOY=path, SANDBOX_NET_TEST=1, root).
func TestDirectEndToEnd(t *testing.T) {
	envoy := os.Getenv("ENVOY")
	if envoy == "" || os.Getenv("SANDBOX_NET_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("needs ENVOY, SANDBOX_NET_TEST=1, and root")
	}
	const gns, ans = "sbxdt-g", "sbxdt-a"
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	for _, ns := range []string{gns, ans} {
		exec.Command("ip", "netns", "del", ns).Run()
		run("ip", "netns", "add", ns)
		t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
		run("ip", "-n", ns, "link", "set", "lo", "up")
	}
	gw, agent := netsetup.LinkAddrs(0)
	allowed, other, blocked := "192.0.2.10", "192.0.2.11", "192.0.2.12"
	run("ip", "link", "add", "sbxdt0", "netns", gns, "type", "veth", "peer", "name", "eth0", "netns", ans)
	run("ip", "-n", gns, "addr", "add", gw.String()+"/30", "dev", "sbxdt0")
	run("ip", "-n", gns, "link", "set", "sbxdt0", "up")
	run("ip", "-n", ans, "addr", "add", agent.String()+"/30", "dev", "eth0")
	run("ip", "-n", ans, "link", "set", "eth0", "up")
	run("ip", "-n", ans, "route", "add", "default", "via", gw.String())
	// the hosts "outside": addresses of the gateway namespace itself, which the gateway reaches
	// through its output chain as it would reach the internet
	run("ip", "-n", gns, "link", "add", "outside", "type", "dummy")
	for _, a := range []string{allowed, other, blocked} {
		run("ip", "-n", gns, "addr", "add", a+"/32", "dev", "outside")
	}
	run("ip", "-n", gns, "link", "set", "outside", "up")
	s := netsetup.Session{ID: "s-direct", GatewayNS: gns, Ports: []int{443, 8443}, Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		BlockCIDRs: []string{blocked + "/32"}, DirectPort: 15001, DirectPorts: []int{443, 8443},
		DirectIPs: []netip.Addr{netip.MustParseAddr(allowed), netip.MustParseAddr(blocked)}}
	cmd := exec.Command("ip", "netns", "exec", gns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(netsetup.GatewayRules(s))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rules: %v\n%s", err, out)
	}
	// netsetup's link rules: the link takes only what is (after the redirect) for the gateway
	run("ip", "netns", "exec", gns, "nft", "insert", "rule", "inet", "sbx", "input", "iifname", "sbxdt0", "ip", "daddr", "!=", gw.String(), "drop")
	// a server that speaks first, as SSH does, on port 8443 of each outside address
	srv := exec.Command("ip", "netns", "exec", gns, "python3", "-c", `
import socket, threading
def serve(a):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((a, 8443)); s.listen()
    while True:
        c,_=s.accept(); c.send(b"SSH-2.0-test-" + a.encode() + b"\n"); c.settimeout(3)
        try: c.recv(64)
        except OSError: pass
        c.close()
for a in ["`+allowed+`", "`+other+`", "`+blocked+`"]:
    threading.Thread(target=serve, args=(a,), daemon=True).start()
threading.Event().wait()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })

	dir := t.TempDir()
	sock := filepath.Join(dir, "authz.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var decisions []authz.Decision
	az := &authz.Server{Record: func(d authz.Decision) { mu.Lock(); decisions = append(decisions, d); mu.Unlock() }}
	allow := []string{"api.github.com", allowed, blocked}
	az.SetPolicies(map[netip.Addr]*authz.Policy{gw: {Allow: allow, Peer: agent, Direct: true}})
	g := grpc.NewServer()
	authv3.RegisterAuthorizationServer(g, az)
	go g.Serve(ln)
	t.Cleanup(g.Stop)
	c := Config{Links: []Link{{Addr: gw, Ports: []int{443, 8443}, Allow: allow, DirectPort: 15001}}, AuthzSocket: sock,
		AdminSocket: filepath.Join(dir, "admin.sock"), Resolvers: s.Resolvers, AccessLog: filepath.Join(dir, "conn.log")}
	b, err := c.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "envoy.json")
	os.WriteFile(conf, b, 0o600)
	e := exec.Command("ip", append([]string{"netns", "exec", gns, envoy}, Args(conf)...)...)
	e.Stderr = os.Stderr
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Process.Kill(); e.Wait() })
	for i := 0; ; i++ {
		if exec.Command("ip", "netns", "exec", gns, "bash", "-c", "exec 3<>/dev/tcp/"+gw.String()+"/15001").Run() == nil {
			break
		}
		if i > 50 {
			t.Fatal("envoy did not listen")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// the client speaks too, as an SSH client does at once: Envoy's connection check runs on the
	// client's first bytes
	dial := func(addr string) (string, error) {
		out, err := exec.Command("ip", "netns", "exec", ans, "timeout", "4", "bash", "-c",
			"exec 3<>/dev/tcp/"+addr+"; echo SSH-2.0-client >&3; head -1 <&3").CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := dial(allowed + "/8443"); err != nil || out != "SSH-2.0-test-"+allowed {
		t.Errorf("the allowlisted address: %q %v", out, err)
	}
	for _, addr := range []string{other + "/8443", blocked + "/8443", allowed + "/22", gw.String() + "/15001"} {
		if out, err := dial(addr); err == nil && out != "" {
			t.Errorf("%s: reached (%q)", addr, out)
		}
	}
	time.Sleep(time.Second) // the log and the checks are written asynchronously
	logb, _ := os.ReadFile(c.AccessLog)
	t.Logf("connection log:\n%s", logb)
	if !strings.Contains(string(logb), `"destination":"`+allowed+`:8443"`) {
		t.Error("the allowed connection is not logged with its destination")
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("decisions: %+v", decisions)
	ok := false
	for _, d := range decisions {
		ok = ok || (d.Allowed && d.Dest == netip.MustParseAddr(allowed))
	}
	if !ok {
		t.Error("the connection check never allowed the address")
	}
}
