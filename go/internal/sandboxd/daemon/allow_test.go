package daemon

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// TestAllow: names added to a running session reach its spec and its gateway's policy (a new
// generation, reloaded), and the audit log; names already there change nothing; a name the spec
// refuses, a session that is not running, and a gateway that fails to reload leave it as it was.
func TestAllow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.d.Start(ctx, spec("s-al", 4096)); err != nil {
		t.Fatal(err)
	}
	n, err := r.d.Allow(ctx, "s-al", []string{"pypi.org", "api.anthropic.com", " files.pythonhosted.org "})
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	pol := r.gw.policies["s-al"]
	if pol.Generation != 1 || !slices.Contains(pol.Links[0].Allow, "pypi.org") || !slices.Contains(pol.Links[0].Allow, "files.pythonhosted.org") {
		t.Errorf("policy %+v", pol.Links[0].Allow)
	}
	s, _ := r.d.Journal.Load("s-al")
	if !slices.Contains(s.Spec.Egress.Allow, "pypi.org") {
		t.Errorf("spec %v", s.Spec.Egress.Allow)
	}
	if ev := strings.Join(auditTypes(t, r.d.AuditRoot, "s-al", "events.jsonl"), ","); !strings.Contains(ev, "allowlist_extended") {
		t.Errorf("events %s", ev)
	}
	// nothing new: no reload
	if n, err := r.d.Allow(ctx, "s-al", []string{"pypi.org"}); err != nil || n != 0 || r.gw.reloads != 1 {
		t.Errorf("repeat: %d %v, %d reloads", n, err, r.gw.reloads)
	}
	// refused names and failures change nothing
	for _, bad := range [][]string{{"bad name!"}, {"*"}} {
		if _, err := r.d.Allow(ctx, "s-al", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	r.gw.reloadErr = context.DeadlineExceeded
	if _, err := r.d.Allow(ctx, "s-al", []string{"example.org"}); err == nil {
		t.Error("a failed reload was reported as done")
	}
	if s, _ := r.d.Journal.Load("s-al"); slices.Contains(s.Spec.Egress.Allow, "example.org") {
		t.Error("the spec took a name its gateway never served")
	}
	if _, err := r.d.Allow(ctx, "s-none", []string{"example.org"}); err == nil {
		t.Error("a session that is not running was widened")
	}
}

// TestAllowIP: an IP address on the agent's allowlist is redirected to the gateway's direct
// listener from launch, and one added by `sandbox allow` reaches the gateway's policy first and
// then the namespace's address set; a name alone leaves the set alone.
func TestAllowIP(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	sp, _ := sessionspec.Decode(bytes.NewReader(spec("s-ip", 4096)))
	sp.Egress.Allow = append(sp.Egress.Allow, "192.168.246.48")
	b, _ := sp.Encode()
	if _, err := r.d.Start(ctx, b); err != nil {
		t.Fatal(err)
	}
	up := r.net.ups[len(r.net.ups)-1]
	if up.DirectPort != 15001 || !slices.Equal(up.DirectIPs, []netip.Addr{netip.MustParseAddr("192.168.246.48")}) || !slices.Contains(up.DirectPorts, 443) {
		t.Errorf("network %+v", up)
	}
	if pol := r.gw.policies["s-ip"]; pol.Links[0].DirectPort != 15001 {
		t.Errorf("gateway policy direct port %d", pol.Links[0].DirectPort)
	}
	if _, err := r.d.Allow(ctx, "s-ip", []string{"pypi.org"}); err != nil || r.net.direct != nil {
		t.Errorf("a name changed the address set: %v %v", err, r.net.direct)
	}
	if n, err := r.d.Allow(ctx, "s-ip", []string{"10.9.8.7"}); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	want := []netip.Addr{netip.MustParseAddr("192.168.246.48"), netip.MustParseAddr("10.9.8.7")}
	if got := r.net.direct[GatewayNetNS("s-ip")]; !slices.Equal(got, want) {
		t.Errorf("address set %v", got)
	}
	if !slices.Contains(r.gw.policies["s-ip"].Links[0].Allow, "10.9.8.7") {
		t.Error("the gateway policy lacks the address")
	}
	// refused addresses never reach the gateway or the set
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "2001:db8::1", "10.200.0.1"} {
		if _, err := r.d.Allow(ctx, "s-ip", []string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// a failed set update is reported, and the spec keeps what it had
	r.net.dirErr = errors.New("nft failed")
	if _, err := r.d.Allow(ctx, "s-ip", []string{"10.9.8.6"}); err == nil {
		t.Error("a failed address update was reported as done")
	}
	if s, _ := r.d.Journal.Load("s-ip"); slices.Contains(s.Spec.Egress.Allow, "10.9.8.6") {
		t.Error("the spec took an address the namespace never redirected")
	}
}
