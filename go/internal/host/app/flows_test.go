package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
)

// TestFlows: the session's gateway records, one line each; a missing session is an error.
func TestFlows(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "logs", "ses-20261126-213445-5114")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "flows.jsonl"), []byte(
		`{"type":"request","decision":"allowed","authority":"api.anthropic.com","method":"POST","path":"/v1/messages","status":200,"rule":"default:forward","start":"2026-11-26T22:37:00Z"}`+"\n"+
			`{"type":"flow","decision":"denied","sni":"evil.example.com","port":443,"reason":"not on the allowlist","start":"2026-11-26T22:37:01Z"}`+"\n"+
			`{"type":"flow","decision":"dependency","dependency":"pg","port":5432,"start":"2026-11-26T22:37:02Z"}`+"\n"+
			`{"type":"flow_start","sni":"long.example.com","port":443,"start":"2026-11-26T22:37:03Z"}`+"\n"+
			`{"type":"flow_start","sni":"done.example.com","port":443,"start":"2026-11-26T22:37:04Z"}`+"\n"+
			`{"type":"flow","decision":"allowed","sni":"done.example.com","port":443,"start":"2026-11-26T22:37:04Z"}`+"\n"+
			`{"type":"dns_refused","decision":"refused","name":"nope.example.org","qtype":"A","reason":"name not allowed","start":"2026-11-26T22:37:05Z"}`+"\n"+
			`{"type":"dns_refused","decision":"refused","name":"nope.example.org","reason":"name not allowed","repeated":3,"start":"2026-11-26T22:38:05Z"}`+"\n"+
			`{"type":"dns_refused","decision":"refused","reason":"too many refused names to list","unlisted":41,"start":"2026-11-26T22:38:05Z"}`+"\n"+
			"not json\n"), 0o600)
	drop := `{"type":"link_drop","time":"2026-11-26T22:37:06Z","dst":"1.1.1.1","dpt":"80","spt":"40000","proto":"TCP","rule":"forward"}` + "\n"
	os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(`{"type":"session_running","time":"T"}`+"\n"+drop+drop+
		strings.Replace(drop, "40000", "40001", 1)+
		`{"type":"link_drop","time":"2026-11-26T22:37:07Z","dst":"fe80::1","proto":"ICMPv6","rule":"blocked"}`+"\n"), 0o600)
	run := func(args ...string) res {
		var out, errb bytes.Buffer
		rc := Run(context.Background(), append([]string{"flows"}, args...), Env{Driver: &driver.Mock{State: driver.Stopped},
			Transport: &fakeTransport{}, Stdout: &out, Stderr: &errb, StateDir: state, Now: func() time.Time { return time.Unix(1800000000, 0) }})
		return res{rc, out.String(), errb.String()}
	}
	r := run("ses-20261126-213445-5114")
	want := "=== Gateway flows for ses-20261126-213445-5114 ===\n" +
		"2026-11-26T22:37:00Z  allowed     api.anthropic.com  POST  /v1/messages  200  default:forward\n" +
		"2026-11-26T22:37:01Z  denied      evil.example.com  (not on the allowlist)\n" +
		"2026-11-26T22:37:02Z  dependency  pg:5432\n" +
		"2026-11-26T22:37:04Z  allowed     done.example.com\n" +
		"2026-11-26T22:37:05Z  refused     nope.example.org  lookup  (name not allowed)\n" +
		"2026-11-26T22:38:05Z  refused     nope.example.org  lookup  (name not allowed)  3 more times\n" +
		"2026-11-26T22:38:05Z  refused     41 more lookups  (too many refused names to list)\n" +
		"2026-11-26T22:37:03Z  opened      long.example.com\n" + // still open, or cut
		"2026-11-26T22:37:06Z  dropped     1.1.1.1:80  tcp  (not through the gateway)  x2\n" +
		"2026-11-26T22:37:06Z  dropped     1.1.1.1:80  tcp  (not through the gateway)\n" +
		"2026-11-26T22:37:07Z  dropped     fe80::1  icmpv6  (blocked address)\n"
	if r.rc != 0 || r.out != want {
		t.Errorf("%d\n%s", r.rc, r.out)
	}
	if r := run("ses-missing"); r.rc != 1 || !strings.Contains(r.err, "Session not found") {
		t.Errorf("%+v", r)
	}
	os.MkdirAll(filepath.Join(state, "x"), 0o700)
	os.WriteFile(filepath.Join(state, "x", "flows.jsonl"), []byte(`{"decision":"allowed"}`+"\n"), 0o600)
	if r := run("../x"); r.rc != 1 || strings.Contains(r.out, "allowed") {
		t.Errorf("%+v", r)
	}
}
