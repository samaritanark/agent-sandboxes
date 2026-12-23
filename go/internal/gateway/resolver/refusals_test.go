package resolver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func refusals(t *testing.T, b *bytes.Buffer) []Refusal {
	t.Helper()
	var out []Refusal
	dec := json.NewDecoder(b)
	for dec.More() {
		var r Refusal
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TestRefusals (P-04, P-05, P-19): every refused lookup is in some record, and a flood writes a
// bounded number of them.
func TestRefusals(t *testing.T) {
	var b bytes.Buffer
	r := &Refusals{W: &b, Now: func() time.Time { return time.Unix(1800000000, 0) }}
	r.Add("nope.example.org", dns.TypeA, "10.200.0.2", "name not allowed")
	if got := refusals(t, &b); len(got) != 1 || got[0] != (Refusal{Start: "2027-01-15T08:00:00.000Z", Name: "nope.example.org", Qtype: "A", Source: "10.200.0.2", Reason: "name not allowed"}) {
		t.Fatalf("not written at once: %+v", got)
	}
	r.Add("nope.example.org", dns.TypeAAAA, "10.200.0.2", "name not allowed")
	r.Add("nope.example.org", dns.TypeA, "10.200.0.2", "name not allowed")
	r.Flush()
	if got := refusals(t, &b); len(got) != 1 || got[0].Repeated != 2 || got[0].Name != "nope.example.org" {
		t.Fatalf("repeats: %+v", got)
	}
	const flood = 5000
	for i := 0; i < flood; i++ {
		r.Add(fmt.Sprintf("x%d.evil.com", i), dns.TypeTXT, "10.200.0.2", "name not allowed")
	}
	r.Flush()
	got := refusals(t, &b)
	if len(got) != MaxNames+1 || got[MaxNames].Unlisted != flood-MaxNames {
		t.Errorf("a flood: %d records, the last %+v", len(got), got[len(got)-1])
	}
	r.Add("x0.evil.com", dns.TypeA, "10.200.0.2", "name not allowed")
	r.Flush()
	r.Flush()
	if got := refusals(t, &b); len(got) != 1 || got[0].Name != "x0.evil.com" {
		t.Errorf("the next window: %+v", got)
	}
}

type fakeWriter struct{ dns.ResponseWriter }

func (fakeWriter) RemoteAddr() net.Addr    { return &net.UDPAddr{IP: net.IPv4(10, 200, 0, 2), Port: 5353} }
func (fakeWriter) WriteMsg(*dns.Msg) error { return nil }

// TestServerRecordsRefusals: each way a lookup is refused is recorded with its reason, and an
// answered one is not.
func TestServerRecordsRefusals(t *testing.T) {
	var b bytes.Buffer
	s := &Server{Refusals: &Refusals{W: &b}}
	ask := func(name string, change func(*dns.Msg)) {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		if change != nil {
			change(m)
		}
		s.ServeDNS(fakeWriter{}, m)
	}
	ask("early.example.org.", nil)
	s.SetPolicy(pol)
	ask("api.anthropic.com.", nil)
	ask("postgres.deps.sandbox.internal.", nil)
	ask("Evil.com.", nil)
	ask("x.gist.github.com.", nil)
	ask("status.example.org.", func(m *dns.Msg) { m.Opcode = dns.OpcodeStatus })
	ask("chaos.example.org.", func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS })
	ask("none.example.org.", func(m *dns.Msg) { m.Question = nil })
	want := []string{"early.example.org: no policy yet, or not an internet query", "evil.com: name not allowed", "x.gist.github.com: blocked name",
		"status.example.org: not a query", "chaos.example.org: no policy yet, or not an internet query", ": not a single question"}
	got := refusals(t, &b)
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, r := range got {
		if r.Name+": "+r.Reason != want[i] || r.Source != "10.200.0.2" {
			t.Errorf("%+v, want %s", r, want[i])
		}
	}
}
