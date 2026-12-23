package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
		if len(a.Rows) == 0 || a.What == "" || a.Script == "" || !strings.Contains("A0 A2 A3", a.Position) {
			t.Errorf("%s is incomplete", a.ID)
		}
		if _, err := regexp.Compile(strings.ReplaceAll(a.Audit, "$T", "t")); err != nil {
			t.Errorf("%s: %v", a.ID, err)
		}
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
