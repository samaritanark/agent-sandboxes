// Package netsetup builds a session's network (design 5.8.1, 5.8.2): egress by topology. Each
// session gets a gateway namespace with one link to its agent's microVM namespace (the CNI ptp
// plugin, run inside the gateway namespace so neither end is in the VM root namespace, S1) and one
// NAT'd uplink to the VM root namespace. nftables in the gateway namespace accept from the link
// only the gateway's listeners and resolver, drop and log the rest, forward nothing, and refuse
// connections to blocked CIDRs and to the uplinks on output (S5); the root namespace drops all
// input from uplinks.
//
// Addresses repeat across sessions (every gateway namespace is separate): link n (0 is the agent,
// then each dependency) is 10.200.n.0/30, the gateway 10.200.n.1 and the microVM 10.200.n.2. Each
// link's rules pin its source and destination to those two addresses, so no microVM reaches
// another's gateway address or another link. Uplinks are /30s in 10.201.0.0/16.
//
// Commands run through Runner (ip, nft, sysctl, the CNI plugin), so the plan is testable.
package netsetup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// LinkAddrs are the gateway and microVM ends of link n.
func LinkAddrs(n int) (gateway, guest netip.Addr) {
	return netip.AddrFrom4([4]byte{10, 200, byte(n), 1}), netip.AddrFrom4([4]byte{10, 200, byte(n), 2})
}

// The agent's link (0).
var (
	GatewayAddr, AgentAddr = LinkAddrs(0)
	uplinkNet              = netip.MustParsePrefix("10.201.0.0/16")
)

// MaxLinks bounds a session's microVMs (the agent and its dependencies).
const MaxLinks = 256

// Link is one microVM's link: its index (0 for the agent) and its network namespace.
type Link struct {
	Index int
	NS    string
	Name  string // for CNI (the container id)
}

// MaxUplinks is how many sessions can have an uplink at once.
const MaxUplinks = 1 << 14 // /30s in a /16

// Names in each gateway namespace.
const (
	UplinkIf = "uplink" // the gateway end of the uplink; every other interface but lo is a microVM link
	GuestIf  = "eth0"   // the microVM's end of its link
	CNIPath  = "/opt/cni/bin"
)

// Session is one session's network.
type Session struct {
	ID         string
	GatewayNS  string
	Links      []Link
	Uplink     int   // the uplink's index (0..MaxUplinks-1)
	Ports      []int // every port any gateway listener serves (each link's rules bound the address)
	BlockCIDRs []string
	Resolvers  []netip.Addr // the gateway's upstream resolvers (exempt from the CIDR block)
	// DirectPort is the gateway's listener for the agent's connections to allowlisted IP
	// addresses, 0 for none: the agent's TCP to an address in the direct4 set, on one of
	// DirectPorts (its egress ports), is redirected there (DirectIPs fills the set; DirectIPsScript
	// replaces it). The port itself takes only redirected connections.
	DirectPort  int
	DirectPorts []int
	DirectIPs   []netip.Addr
}

// UplinkAddrs are the root and gateway ends of uplink index n.
func UplinkAddrs(n int) (root, gw netip.Addr) {
	base := uplinkNet.Addr().As4()
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(n*4)
	a := func(x uint32) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
	}
	return a(v + 1), a(v + 2)
}

// RootIf is the root end of uplink n (interface names are at most 15 bytes).
func RootIf(n int) string { return "sbxu" + strconv.Itoa(n) }

// Runner runs a command with optional stdin and returns its standard output.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

// RootRules is the VM root namespace's table (installed once, by sandboxd at start): no input from
// any uplink (the gateway namespaces cannot reach sshd, sandboxd, or anything local), no
// forwarding from one uplink to another, and NAT for the uplinks' traffic to the VM's uplink.
func RootRules() string {
	return `table inet sandbox
delete table inet sandbox
table inet sandbox {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "sbxu*" counter drop
	}
	# the declared host endpoints (design 5.2.6) and the uplink of the session that declared each:
	# another session's gateway may not reach them (HostEndpointsScript fills both)
	set hostep { type ipv4_addr . inet_service; }
	set hostep_owner { type ifname . ipv4_addr . inet_service; }
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "sbxu*" oifname "sbxu*" counter drop
		iifname "sbxu*" meta l4proto { tcp, udp } ip daddr . th dport @hostep iifname . ip daddr . th dport != @hostep_owner counter log prefix "sbx hostep " reject
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr ` + uplinkNet.String() + ` oifname != "sbxu*" masquerade
	}
}
`
}

// HostEndpoint is a declared host endpoint and the uplink of the session that declared it.
type HostEndpoint struct {
	Uplink int
	Addr   netip.Addr
	Port   int
}

// HostEndpointsScript replaces the root table's declared endpoints with eps (RootRules' sets).
func HostEndpointsScript(eps []HostEndpoint) (string, error) {
	var b strings.Builder
	b.WriteString("flush set inet sandbox hostep\nflush set inet sandbox hostep_owner\n")
	var ep, own []string
	seen := map[string]bool{}
	for _, e := range eps {
		if !e.Addr.Is4() || e.Port < 1 || e.Port > 65535 || e.Uplink < 0 || e.Uplink >= MaxUplinks {
			return "", fmt.Errorf("netsetup: bad host endpoint %v:%d on uplink %d", e.Addr, e.Port, e.Uplink)
		}
		k := fmt.Sprintf("%s . %d", e.Addr, e.Port)
		if !seen[k] {
			seen[k] = true
			ep = append(ep, k)
		}
		own = append(own, fmt.Sprintf("%q . %s", RootIf(e.Uplink), k))
	}
	if len(ep) > 0 {
		fmt.Fprintf(&b, "add element inet sandbox hostep { %s }\n", strings.Join(ep, ", "))
		fmt.Fprintf(&b, "add element inet sandbox hostep_owner { %s }\n", strings.Join(own, ", "))
	}
	return b.String(), nil
}

// DirectIPsScript replaces a gateway namespace's allowlisted addresses (GatewayRules' direct4 set;
// `sandbox allow`), run with nft -f in that namespace.
func DirectIPsScript(ips []netip.Addr) (string, error) {
	var b strings.Builder
	b.WriteString("flush set inet sbx direct4\n")
	var el []string
	for _, a := range ips {
		if !a.Is4() {
			return "", fmt.Errorf("netsetup: bad allowlisted address %v", a)
		}
		el = append(el, a.String())
	}
	if len(el) > 0 {
		fmt.Fprintf(&b, "add element inet sbx direct4 { %s }\n", strings.Join(el, ", "))
	}
	return b.String(), nil
}

func joinInts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}

// GatewayRules is a session's gateway namespace table.
// logPrefix tags a session's drops in the kernel log ("sbx <session> <what> "), so each bypass
// attempt can be traced to its session (nftables allows 127 bytes).
func logPrefix(s Session, what string) string {
	p := "sbx " + s.ID + " " + what + " "
	if len(p) > 120 {
		p = p[:120]
	}
	return p
}

func GatewayRules(s Session) string {
	ports := append([]int(nil), s.Ports...)
	sort.Ints(ports)
	var b strings.Builder
	fmt.Fprintf(&b, "table inet sbx {\n")
	if len(s.BlockCIDRs) > 0 {
		var v4, v6 []string
		for _, c := range s.BlockCIDRs {
			if p, err := netip.ParsePrefix(c); err == nil && p.Addr().Is4() {
				v4 = append(v4, p.Masked().String())
			} else if err == nil {
				v6 = append(v6, p.Masked().String())
			}
		}
		if len(v4) > 0 {
			fmt.Fprintf(&b, "\tset blocked4 { type ipv4_addr; flags interval; auto-merge; elements = { %s } }\n", strings.Join(v4, ", "))
		}
		if len(v6) > 0 {
			fmt.Fprintf(&b, "\tset blocked6 { type ipv6_addr; flags interval; auto-merge; elements = { %s } }\n", strings.Join(v6, ", "))
		}
	}
	gwAddr, agentAddr := LinkAddrs(0)
	direct := ""
	if s.DirectPort != 0 {
		var ips []string
		for _, a := range s.DirectIPs {
			ips = append(ips, a.String())
		}
		elems := ""
		if len(ips) > 0 {
			elems = fmt.Sprintf(" elements = { %s };", strings.Join(ips, ", "))
		}
		dports := append([]int(nil), s.DirectPorts...)
		sort.Ints(dports)
		// the agent's connections to an allowlisted address go to the gateway's direct listener,
		// which recovers the address (Envoy's original_dst) and connects to it after its checks
		fmt.Fprintf(&b, "\tset direct4 { type ipv4_addr;%s }\n", elems)
		fmt.Fprintf(&b, "\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"+
			"\t\tip saddr %s ip daddr @direct4 tcp dport { %s } counter dnat ip to %s:%d\n\t}\n",
			agentAddr, joinInts(dports), gwAddr, s.DirectPort)
		direct = fmt.Sprintf("ip daddr %s tcp dport %d ct status dnat accept\n\t\t", gwAddr, s.DirectPort)
	}
	links := fmt.Sprintf(`iifname != { "lo", %q }`, UplinkIf)
	// each link's address rules are inserted ahead of these once its interface exists (linkRules)
	fmt.Fprintf(&b, `	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		# replies: to the gateway's own connections out of the uplink and into a dependency's link
		# (5.8.6), and to what a link was allowed to open (each link's address rules come first)
		ct state established,related accept
		%s tcp dport { %s } accept
		%s meta l4proto { tcp, udp } th dport 53 accept
		%scounter log prefix %q drop
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		counter log prefix %q drop
	}
	chain output {
		type filter hook output priority filter; policy accept;
`, links, joinInts(ports), links, direct, logPrefix(s, "drop"), logPrefix(s, "forward"))
	for _, r := range s.Resolvers {
		fmt.Fprintf(&b, "\t\tip daddr %s meta l4proto { tcp, udp } th dport 53 accept\n", r)
	}
	// the uplinks, every session's and the VM's ends of them, are never a destination: another
	// session's gateway (an allowed name may resolve to one) is refused here, and on record, not
	// only by the VM's forward rule (RootRules)
	fmt.Fprintf(&b, "\t\tip daddr %s counter log prefix %q reject\n", uplinkNet, logPrefix(s, "blocked"))
	if strings.Contains(b.String(), "set blocked4") {
		fmt.Fprintf(&b, "\t\tip daddr @blocked4 counter log prefix %q reject\n", logPrefix(s, "blocked"))
	}
	if strings.Contains(b.String(), "set blocked6") {
		fmt.Fprintf(&b, "\t\tip6 daddr @blocked6 counter log prefix %q reject\n", logPrefix(s, "blocked"))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// linkRules pin link n's interface to its two addresses: a packet from it must come from the
// microVM's address (no spoofing) and be for the gateway's address on that link (the weak-host
// model would otherwise accept it for any local address, another link's included).
func linkRules(s Session, ifname string, n int) []string {
	gw, guest := LinkAddrs(n)
	return []string{
		fmt.Sprintf(`insert rule inet sbx input iifname %q ip daddr != %s counter log prefix %q drop`, ifname, gw, logPrefix(s, "weakhost")),
		fmt.Sprintf(`insert rule inet sbx input iifname %q ip saddr != %s counter log prefix %q drop`, ifname, guest, logPrefix(s, "spoof")),
	}
}

// ptpConfig is the CNI configuration of link n.
func ptpConfig(n int) string {
	gw, guest := LinkAddrs(n)
	c := map[string]any{
		"cniVersion": "1.0.0", "name": "sandbox", "type": "ptp", "ipMasq": false, "mtu": 1500,
		"ipam": map[string]any{"type": "static",
			"addresses": []map[string]string{{"address": guest.String() + "/30", "gateway": gw.String()}},
			"routes":    []map[string]string{{"dst": "0.0.0.0/0"}}},
	}
	b, _ := json.Marshal(c)
	return string(b)
}

// Down deletes uplink n's root-namespace end, which takes the gateway end with it. Deleting the
// gateway namespace usually does that already, but not while anything holds the namespace open
// (a process in it), and then the next session given index n could not make its uplink. An
// interface already gone is not an error.
func Down(ctx context.Context, r Runner, n int) error {
	if n < 0 || n >= MaxUplinks {
		return fmt.Errorf("netsetup: bad uplink index %d", n)
	}
	_, err := r.Run(ctx, "", "ip", "link", "del", RootIf(n))
	if err == nil {
		return nil
	}
	if _, lerr := r.Run(ctx, "", "ip", "-o", "link", "show", "dev", RootIf(n)); lerr != nil {
		return nil // not there
	}
	return fmt.Errorf("netsetup: deleting %s: %w", RootIf(n), err)
}

// Up builds the session's network; its namespaces (GatewayNS and each link's) must exist.
func Up(ctx context.Context, r Runner, s Session) error {
	if s.Uplink < 0 || s.Uplink >= MaxUplinks {
		return fmt.Errorf("netsetup: uplink index %d out of range", s.Uplink)
	}
	if len(s.Links) == 0 || len(s.Links) > MaxLinks {
		return fmt.Errorf("netsetup: %d links", len(s.Links))
	}
	if s.DirectPort != 0 {
		if s.DirectPort < 1 || s.DirectPort > 65535 || slices.Contains(s.Ports, s.DirectPort) || len(s.DirectPorts) == 0 {
			return fmt.Errorf("netsetup: bad direct port %d", s.DirectPort)
		}
		for _, a := range s.DirectIPs {
			if !a.Is4() {
				return fmt.Errorf("netsetup: bad allowlisted address %v", a)
			}
		}
	}
	rootAddr, gwAddr := UplinkAddrs(s.Uplink)
	gw := func(args ...string) []string { return append([]string{"netns", "exec", s.GatewayNS}, args...) }
	run := func(stdin string, name string, args ...string) (string, error) {
		out, err := r.Run(ctx, stdin, name, args...)
		if err != nil {
			return "", fmt.Errorf("netsetup %s: %w", strings.Join(append([]string{name}, args...), " "), err)
		}
		return out, nil
	}
	for _, st := range [][]string{
		// no forwarding in the gateway namespace (nftables is the second layer); the gateway's
		// unprivileged user may bind 53 and 443
		gw("sysctl", "-q", "-w", "net.ipv4.ip_forward=0", "net.ipv4.ip_unprivileged_port_start=0"),
		{"link", "add", RootIf(s.Uplink), "type", "veth", "peer", "name", UplinkIf, "netns", s.GatewayNS},
		{"addr", "add", rootAddr.String() + "/30", "dev", RootIf(s.Uplink)},
		{"link", "set", RootIf(s.Uplink), "up"},
		gw("ip", "addr", "add", gwAddr.String()+"/30", "dev", UplinkIf),
		gw("ip", "link", "set", UplinkIf, "up"),
		gw("ip", "route", "add", "default", "via", rootAddr.String()),
	} {
		if _, err := run("", "ip", st...); err != nil {
			return err
		}
	}
	// the rules go in before any link exists
	if _, err := run(GatewayRules(s), "ip", gw("nft", "-f", "-")...); err != nil {
		return err
	}
	for _, l := range s.Links {
		if l.Index < 0 || l.Index >= MaxLinks {
			return fmt.Errorf("netsetup: link index %d out of range", l.Index)
		}
		// ptp, run in the gateway namespace with the microVM's as CNI_NETNS: neither end is in the
		// VM root namespace
		if _, err := run(ptpConfig(l.Index), "ip", gw("env", "CNI_COMMAND=ADD", "CNI_CONTAINERID="+l.Name,
			"CNI_NETNS=/var/run/netns/"+l.NS, "CNI_IFNAME="+GuestIf, "CNI_PATH="+CNIPath, CNIPath+"/ptp")...); err != nil {
			return err
		}
		_, guest := LinkAddrs(l.Index)
		out, err := run("", "ip", gw("ip", "-o", "route", "get", guest.String())...)
		if err != nil {
			return err
		}
		ifname := routeDev(out)
		if ifname == "" || ifname == UplinkIf || ifname == "lo" {
			return fmt.Errorf("netsetup: no link interface for %s in %q", guest, out)
		}
		if _, err := run(strings.Join(linkRules(s, ifname, l.Index), "\n")+"\n", "ip", gw("nft", "-f", "-")...); err != nil {
			return err
		}
	}
	return nil
}

// routeDev is the interface in `ip -o route get` output ("10.200.0.2 dev vethX src ...").
func routeDev(out string) string {
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}
