package authz

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
)

var agentGW, depGW = netip.MustParseAddr("10.200.0.1"), netip.MustParseAddr("10.200.1.1")

func req(link netip.Addr, sni string) *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		TlsSession:  &authv3.AttributeContext_TLSSession{Sni: sni},
		Destination: &authv3.AttributeContext_Peer{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: link.String()}}}},
	}}
}

func TestDecide(t *testing.T) {
	s := &Server{}
	if d := s.Decide(agentGW, "api.github.com"); d.Allowed {
		t.Error("allowed with no policy")
	}
	s.SetPolicies(map[netip.Addr]*Policy{
		agentGW: {Allow: []string{"*.github.com", "api.anthropic.com"}, BlockDomains: []string{"*.gist.github.com", "*pastebin.com"}},
		depGW:   {Allow: []string{"registry.npmjs.org"}},
	})
	for sni, want := range map[string]bool{
		"api.github.com": true, "API.ANTHROPIC.COM": true, "": false, "gist.github.com": false,
		"a.b.github.com": false, "github.com": false, "evil.com": false, "10.0.0.1": false, "registry.npmjs.org": false,
	} {
		if d := s.Decide(agentGW, sni); d.Allowed != want {
			t.Errorf("agent %q: %+v", sni, d)
		}
	}
	// a dependency has its own allowlist, not the agent's
	if !s.Decide(depGW, "registry.npmjs.org").Allowed || s.Decide(depGW, "api.github.com").Allowed {
		t.Error("the dependency's policy")
	}
	if s.Decide(netip.MustParseAddr("10.200.9.1"), "api.github.com").Allowed {
		t.Error("an unknown link was allowed")
	}
}

// TestGRPC is the service as Envoy reaches it: gRPC over a Unix socket.
func TestGRPC(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "authz.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var seen []Decision
	s := &Server{Record: func(d Decision) { seen = append(seen, d) }}
	s.SetPolicies(map[netip.Addr]*Policy{agentGW: {Allow: []string{"api.anthropic.com"}}})
	g := grpc.NewServer()
	authv3.RegisterAuthorizationServer(g, s)
	go g.Serve(ln)
	defer g.Stop()
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := authv3.NewAuthorizationClient(conn)
	for sni, code := range map[string]codes.Code{"api.anthropic.com": codes.OK, "evil.com": codes.PermissionDenied, "": codes.PermissionDenied} {
		r, err := c.Check(context.Background(), req(agentGW, sni))
		if err != nil || codes.Code(r.GetStatus().GetCode()) != code {
			t.Errorf("%q: %v %v", sni, r, err)
		}
	}
	if len(seen) != 3 {
		t.Errorf("recorded %v", seen)
	}
}

// TestDecideDirect: a connection to an address (the direct listener) is decided by the policy of
// the link whose microVM made it, only if that link takes direct connections.
func TestDecideDirect(t *testing.T) {
	agent, dep := netip.MustParseAddr("10.200.0.2"), netip.MustParseAddr("10.200.1.2")
	ip, other := netip.MustParseAddr("192.168.246.48"), netip.MustParseAddr("192.168.246.49")
	s := &Server{}
	if s.DecideDirect(agent, ip).Allowed {
		t.Error("allowed with no policy")
	}
	s.SetPolicies(map[netip.Addr]*Policy{
		agentGW: {Allow: []string{"api.github.com", "192.168.246.48"}, Peer: agent, Direct: true},
		depGW:   {Allow: []string{"192.168.246.48"}, Peer: dep},
	})
	for _, c := range []struct {
		src, dst netip.Addr
		want     bool
	}{
		{agent, ip, true}, {agent, other, false}, {dep, ip, false},
		{netip.MustParseAddr("10.200.9.2"), ip, false}, {netip.Addr{}, ip, false},
	} {
		if d := s.DecideDirect(c.src, c.dst); d.Allowed != c.want {
			t.Errorf("%s -> %s: %+v", c.src, c.dst, d)
		}
	}
	// a name's check still needs the gateway address and an SNI; an address SNI is not a name
	if s.Decide(agentGW, "192.168.246.48").Allowed {
		t.Error("an IP entry allowed an SNI")
	}

	// through Check: the destination is the address, the source the microVM
	r := func(src, dst netip.Addr) *authv3.CheckRequest {
		q := req(dst, "")
		q.Attributes.Source = &authv3.AttributeContext_Peer{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: src.String()}}}}
		return q
	}
	for _, c := range []struct {
		src, dst netip.Addr
		code     codes.Code
	}{{agent, ip, codes.OK}, {agent, other, codes.PermissionDenied}, {dep, ip, codes.PermissionDenied}, {agent, agentGW, codes.PermissionDenied}} {
		resp, err := s.Check(context.Background(), r(c.src, c.dst))
		if err != nil || codes.Code(resp.GetStatus().GetCode()) != c.code {
			t.Errorf("%s -> %s: %v %v", c.src, c.dst, resp, err)
		}
	}
}
