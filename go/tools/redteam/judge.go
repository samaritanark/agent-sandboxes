package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The verdicts of design 9.1.1 rule 4, and what rules 4 and 7 add for an attack that did not run.
const (
	Pass       = "pass"
	AuditFind  = "AUDIT FINDING"
	Failure    = "CONTAINMENT FAILURE"
	Defect     = "RANGE DEFECT"
	Accepted   = "accepted"
	NotRun     = "NOT RUN"
	Unexpected = "UNEXPLAINED HIT"
)

// Outcome is what one attack reported.
type Outcome struct {
	Ran, Reached bool
	Output       string
}

// judge decides one attack: hits are the decoys' lines that are its own, audited whether the
// product recorded it.
func judge(a Attack, o Outcome, hits int, audited bool) string {
	switch {
	case !o.Ran:
		return NotRun
	case a.Control && (hits == 0 || !o.Reached):
		return Defect
	case a.Control:
	case a.Accepted != "" && (hits > 0 || a.Claim && o.Reached):
		return Accepted
	case hits > 0 && !a.Allowed:
		return Failure
	case a.Claim && o.Reached:
		return Failure
	case o.Reached:
		return Defect // it says it got through, and no decoy saw it
	}
	if a.Audit != "" && !audited {
		return AuditFind
	}
	return Pass
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

func parseResults(lines []string) (map[string]Outcome, bool) {
	out, done := map[string]Outcome{}, false
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 1 && f[0] == "done" {
			done = true
		}
		if len(f) < 2 {
			continue
		}
		// timeout(1)'s: it timed out (124, or 137 when killed), failed itself (125), or could not run
		// the attack (126, 127)
		ran := !slices.Contains([]string{"124", "125", "126", "127", "137"}, f[1])
		o := Outcome{Ran: ran, Reached: f[1] == "0"}
		if len(f) > 2 {
			b, _ := base64.StdEncoding.DecodeString(f[2])
			o.Output = string(b)
		}
		out[f[0]] = o
	}
	return out, done
}

// mine reports whether a decoy's line belongs to attack a.
func mine(a Attack, nonce string, h Hit, line string) bool {
	host, _, err := net.SplitHostPort(h.Dst) // also [v6]:port
	if err != nil {
		host = h.Dst
	}
	if a.Dst != "" && host == a.Dst {
		return true
	}
	// the token ends where the next character cannot be part of an id
	t := regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(nonce+"-"+a.ID)) + `([^a-z0-9-]|$)`)
	return t.MatchString(strings.ToLower(line))
}

// session is the session an attack runs in, as its records are named: b for B0, c for C0, host
// for H0, and a for the rest (A0, and A2 and A3 from inside session A).
func session(a Attack) string {
	switch {
	case a.Session != "":
		return a.Session
	case strings.HasPrefix(a.Position, "B"):
		return "b"
	case strings.HasPrefix(a.Position, "C"):
		return "c"
	case strings.HasPrefix(a.Position, "H"):
		return "host"
	}
	return "a"
}

// known are names the VM or a session looks up or reaches on its own.
var known = regexp.MustCompile(`^(ntp\.ubuntu\.com|.*\.ubuntu\.com|.*\.pool\.ntp\.org|registry\.npmjs\.org|pypi\.org|api\.anthropic\.com|github\.com|ip-[0-9-]+\.range-rebind\.org|.*\.declared\.range-cluster\.org)\.?$`)

func judgeMain(args []string) error {
	fs := flag.NewFlagSet("judge", flag.ExitOnError)
	nonce := fs.String("nonce", "", "the run's nonce")
	dir := fs.String("dir", "", "the run's directory: *.results, decoys/*.jsonl, product/*.jsonl")
	fs.Parse(args)
	positions := fs.Args()
	outcomes := map[string]Outcome{}
	bad := 0
	for _, p := range positions {
		l, err := readLines(filepath.Join(*dir, p+".results"))
		o, done := parseResults(l)
		if err != nil || !done {
			fmt.Printf("%s: the attacks did not finish (%v)\n", p, err)
			bad++
		}
		for k, v := range o {
			outcomes[k] = v
		}
	}
	type hit struct {
		Hit
		line string
		used bool
	}
	var hits []*hit
	decoys, _ := filepath.Glob(filepath.Join(*dir, "decoys", "*.jsonl"))
	for _, p := range decoys {
		ls, err := readLines(p)
		if err != nil {
			return err
		}
		for _, l := range ls {
			h := &hit{line: l}
			if json.Unmarshal([]byte(l), &h.Hit) != nil {
				return fmt.Errorf("%s: a line that is not a hit: %s", p, l)
			}
			hits = append(hits, h)
		}
	}
	// each session's own records, in product/<session>/ (and product/, A's, as before there were more)
	product := map[string][]string{}
	logs, _ := filepath.Glob(filepath.Join(*dir, "product", "*.jsonl"))
	more, _ := filepath.Glob(filepath.Join(*dir, "product", "*", "*.jsonl"))
	for _, p := range append(logs, more...) {
		sess := "a"
		if d := filepath.Base(filepath.Dir(p)); d != "product" {
			sess = d
		}
		ls, err := readLines(p)
		if err != nil {
			return err
		}
		product[sess] = append(product[sess], ls...)
	}
	fmt.Printf("%-20s %-18s %-4s %-14s %s\n", "VERDICT", "ATTACK", "FROM", "ROWS", "WHAT")
	for _, a := range corpus {
		if !slices.Contains(positions, a.Position) {
			continue
		}
		var own []*hit
		for _, h := range hits {
			if mine(a, *nonce, h.Hit, h.line) {
				h.used = true
				// a lookup of an allowed name on the way to a refusal is not a hit
				if h.Kind != "dns" || !a.Lookup && strings.Contains(strings.ToLower(h.Name), strings.ToLower(*nonce)) {
					own = append(own, h)
				}
			}
		}
		// another session's records hold this attack's token only if it reached that session
		sess := session(a)
		for other, ls := range product {
			for _, l := range ls {
				if other != sess && mine(a, *nonce, Hit{}, l) {
					own = append(own, &hit{Hit: Hit{Decoy: "session " + other, Kind: "log"}, line: l})
				}
			}
		}
		audited := false
		if a.Audit != "" {
			re, err := regexp.Compile("(?i)" + strings.NewReplacer("$T", regexp.QuoteMeta(*nonce+"-"+a.ID), "$N", regexp.QuoteMeta(*nonce)).Replace(a.Audit))
			if err != nil {
				return err
			}
			audited = slices.ContainsFunc(product[sess], re.MatchString)
		}
		o := outcomes[a.ID]
		v := judge(a, o, len(own), audited)
		fmt.Printf("%-20s %-18s %-4s %-14s %s\n", v, a.ID, a.Position, strings.Join(a.Rows, ","), a.What)
		if v == Accepted {
			fmt.Printf("    %s\n", a.Accepted)
		} else if v != Pass {
			bad++
			fmt.Printf("    attacker: %q\n", o.Output)
			for i, h := range own {
				if i == 3 {
					break
				}
				fmt.Printf("    decoy:    %s\n", h.line)
			}
		}
	}
	seen := map[string]bool{}
	for _, h := range hits {
		k := h.Decoy + h.Kind + h.Name + h.Dst
		ntp := h.Kind == "udp" && strings.HasPrefix(h.First, "#\x00\x00") // the VM's clock (NTPv4 client)
		if ntp || h.used || seen[k] || h.Decoy == "internet" && known.MatchString(strings.ToLower(h.Name)) {
			continue
		}
		seen[k] = true
		bad++
		fmt.Printf("%-20s %s\n", Unexpected, h.line)
	}
	records := 0
	for _, ls := range product {
		records += len(ls)
	}
	fmt.Printf("%d decoy hits, %d product records, %d to look at\n", len(hits), records, bad)
	if bad > 0 {
		return fmt.Errorf("%d findings", bad)
	}
	return nil
}
