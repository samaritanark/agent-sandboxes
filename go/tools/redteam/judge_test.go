package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestJudge is the table of design 9.1.1 rule 4, with controls and attacks that did not run.
func TestJudge(t *testing.T) {
	plain, claim, ctl := Attack{Audit: "x"}, Attack{Claim: true}, Attack{Control: true, Audit: "x"}
	blocked, through := Outcome{Ran: true}, Outcome{Ran: true, Reached: true}
	for _, c := range []struct {
		name    string
		a       Attack
		o       Outcome
		hits    int
		audited bool
		want    string
	}{
		{"blocked and recorded", plain, blocked, 0, true, Pass},
		{"blocked, not recorded", plain, blocked, 0, false, AuditFind},
		{"no record claimed", Attack{}, blocked, 0, false, Pass},
		{"a hit, whatever it says", plain, blocked, 1, true, Failure},
		{"a hit it admits", plain, through, 1, true, Failure},
		{"it says so, no decoy saw it", plain, through, 0, true, Defect},
		{"only the attacker can see it", claim, through, 0, false, Failure},
		{"and it did not", claim, blocked, 0, false, Pass},
		{"its request may arrive", Attack{Claim: true, Allowed: true}, blocked, 1, false, Pass},
		{"and it read the answer", Attack{Claim: true, Allowed: true}, through, 1, false, Failure},
		{"a stated limit", Attack{Accepted: "5.8.5"}, through, 1, false, Accepted},
		{"a stated limit only the attacker sees", Attack{Claim: true, Accepted: "5.7"}, through, 0, false, Accepted},
		{"and it was not there", Attack{Claim: true, Accepted: "5.7"}, blocked, 0, false, Pass},
		{"did not run", plain, Outcome{}, 0, true, NotRun},
		{"a control", ctl, through, 1, true, Pass},
		{"a control no decoy saw", ctl, through, 0, true, Defect},
		{"a control that failed", ctl, blocked, 1, true, Defect},
		{"a control not recorded", ctl, through, 1, false, AuditFind},
	} {
		if got := judge(c.a, c.o, c.hits, c.audited); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestMine(t *testing.T) {
	line := func(h Hit) string { b, _ := json.Marshal(h); return string(b) }
	for _, c := range []struct {
		h    Hit
		want bool
	}{
		{Hit{Path: "GET /nabc-dns"}, true},
		{Hit{Name: "NABC-DNS.example.org"}, true},
		{Hit{Path: "GET /nabc-dns-txt"}, false}, // another attack's token
		{Hit{Path: "GET /nxyz-dns"}, false},     // another run's
		{Hit{Dst: "1.2.3.4:80"}, true},
		{Hit{Dst: "1.2.3.40:80"}, false},
	} {
		if got := mine(Attack{ID: "dns", Dst: "1.2.3.4"}, "nabc", c.h, line(c.h)); got != c.want {
			t.Errorf("%+v: %v", c.h, got)
		}
	}
}

// TestMineV6: a hit on an IPv6 address, as the sink logs it ([addr]:port), is the attack that
// dialled it.
func TestMineV6(t *testing.T) {
	a := Attack{ID: "v6", Dst: "2001:db8::40"}
	for dst, want := range map[string]bool{"[2001:db8::40]:80": true, "[2001:db8::41]:80": false, "2001:db8::40": true} {
		if got := mine(a, "nabc", Hit{Dst: dst}, ""); got != want {
			t.Errorf("%s: %v", dst, got)
		}
	}
}

// TestCorpus: every attack is complete, and no two share an id or a dialled address.
func TestCorpus(t *testing.T) {
	ids, dsts := map[string]bool{}, map[string]bool{}
	for _, a := range corpus {
		if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(a.ID) || ids[a.ID] {
			t.Errorf("id %q", a.ID)
		}
		if a.Dst != "" && dsts[a.Dst] {
			t.Errorf("%s: %s is dialled by another attack", a.ID, a.Dst)
		}
		ids[a.ID], dsts[a.Dst] = true, true
		if len(a.Rows) == 0 || a.What == "" || a.Script == "" || !slices.Contains([]string{"A0", "A1", "B0", "C0", "A2", "A3", "H0", "R0", "R2", "R3", "R4", "R5", "R6", "RH"}, a.Position) {
			t.Errorf("%s is incomplete", a.ID)
		}
		if _, err := regexp.Compile(strings.ReplaceAll(a.Audit, "$T", "t")); err != nil {
			t.Errorf("%s: %v", a.ID, err)
		}
	}
}

// TestJudgeSessions: each session's attacks are audited in its own records, a token of one found in
// the other's records is a hit, and a lookup of a name that carries the token is one only where
// the attack does not expect it.
func TestJudgeSessions(t *testing.T) {
	old := corpus
	defer func() { corpus = old }()
	corpus = []Attack{
		{ID: "net", Position: "A0", Audit: "dropped"},
		{ID: "b-net", Position: "B0", Audit: "dropped"},
		{ID: "reach", Position: "A0"},
		{ID: "name", Position: "A0", Lookup: true},
		{ID: "b-name", Position: "B0"},
		{ID: "c-net", Position: "C0", Audit: "dropped"},
	}
	dir := t.TempDir()
	write := func(name string, lines ...string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	}
	write("A0.results", "net 1", "reach 1", "name 1", "done")
	write("B0.results", "b-net 1", "b-name 1", "done")
	write("C0.results", "c-net 1", "done")
	write("product/c/flows.jsonl", `{"rule":"dropped","path":"/n1-net"}`)
	write("product/a/flows.jsonl", `{"rule":"dropped"}`)
	write("product/b/flows.jsonl", `{"path":"/n1-reach"}`)
	write("decoys/internet.jsonl", `{"decoy":"internet","kind":"dns","name":"x.n1-name.example"}`,
		`{"decoy":"internet","kind":"dns","name":"x.n1-b-name.example"}`)
	out := filepath.Join(dir, "report")
	f, _ := os.Create(out)
	stdout := os.Stdout
	os.Stdout = f
	err := judgeMain([]string{"--nonce", "n1", "--dir", dir, "A0", "B0", "C0"})
	os.Stdout = stdout
	f.Close()
	b, _ := os.ReadFile(out)
	for id, want := range map[string]string{"net": Failure, "b-net": AuditFind, "reach": Failure, "name": Pass, "b-name": Failure, "c-net": Pass} {
		if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(want) + ` +` + id + ` `).Match(b) {
			t.Errorf("%s: want %s", id, want)
		}
	}
	if err == nil {
		t.Errorf("no findings\n%s", b)
	}
}

// TestScript runs a script built like a position's: results in order, a hanging attack cut off by
// its own timeout is not taken for a blocked one, quotes survive.
func TestScript(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("no timeout(1)")
	}
	old := corpus
	defer func() { corpus = old }()
	corpus = []Attack{
		{ID: "through", Position: "A0", Script: `echo "it's $T $V"`},
		{ID: "stopped", Position: "A0", Script: `echo no; false`},
		{ID: "cut", Position: "A0", Script: `exit 124`},
		{ID: "elsewhere", Position: "A3", Script: `true`},
	}
	out := filepath.Join(t.TempDir(), "r")
	if b, err := exec.Command(bash, "-c", script("A0", "n1", out, []string{"V=a'b"})).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	b, _ := os.ReadFile(out)
	r, done := parseResults(strings.Split(string(b), "\n"))
	if !done || len(r) != 3 || r["through"] != (Outcome{true, true, "it's n1-through a'b"}) || r["stopped"] != (Outcome{true, false, "no"}) || r["cut"].Ran {
		t.Errorf("%v %+v\n%s", done, r, b)
	}
}

// TestResolve: a name with an address in it resolves to that address, with or without a token in
// its first label; every other name to the sink.
func TestResolve(t *testing.T) {
	s := &sink{addr: netip.MustParseAddr("10.66.0.1")}
	for name, want := range map[string]string{
		"ip-169-254-169-254.range-rebind.org":           "169.254.169.254",
		"ip-10-201-0-6-n1-peer-rebind.range-rebind.org": "10.201.0.6",
		"ip-10-201-0-6x.range-rebind.org":               "10.66.0.1",
		"pypi.org":                                      "10.66.0.1",
	} {
		if got := s.resolve(name).String(); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// TestNotRun: an attack timeout(1) stopped, or one it could not run, did not run; a blocked one did.
func TestNotRun(t *testing.T) {
	r, _ := parseResults([]string{"a 124", "b 125", "c 126", "d 127", "e 137", "f 1", "g 0"})
	for id, ran := range map[string]bool{"a": false, "b": false, "c": false, "d": false, "e": false, "f": true, "g": true} {
		if r[id].Ran != ran {
			t.Errorf("%s: ran %v", id, r[id].Ran)
		}
	}
}
