package auditlog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func records(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %s", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

func TestAppendAndReopen(t *testing.T) {
	root := t.TempDir()
	f, err := Open(root, "s-one", Events)
	if err != nil {
		t.Fatal(err)
	}
	f.Append("session_start", map[string]any{"agent": "claude"})
	f.Append("session_end", map[string]any{"end_reason": "operator stop", "seq": 99, "session": "forged"})
	g, _ := Open(root, "s-one", Events) // continues the sequence
	g.Append("note", nil)
	r := records(t, filepath.Join(root, "s-one", Events))
	if len(r) != 3 || r[0]["seq"] != 1.0 || r[1]["seq"] != 2.0 || r[2]["seq"] != 3.0 {
		t.Fatalf("%v", r)
	}
	if r[1]["session"] != "s-one" || r[1]["end_reason"] != "operator stop" {
		t.Errorf("a field overrode the envelope: %v", r[1])
	}
	if st, _ := os.Stat(filepath.Join(root, "s-one")); st.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", st.Mode())
	}
	if _, err := Open(root, "../x", Events); err == nil {
		t.Error("bad session id")
	}
	if _, err := Open(root, "s-one", "other.log"); err == nil {
		t.Error("unknown file")
	}
}

func TestCap(t *testing.T) {
	root := t.TempDir()
	f, _ := Open(root, "s-cap", Flows)
	f.max = 400
	for i := 0; i < 20; i++ {
		f.Append("flow", map[string]any{"sni": strings.Repeat("x", 40)})
	}
	r := records(t, filepath.Join(root, "s-cap", Flows))
	last := r[len(r)-1]
	if last["type"] != "audit_truncated" || len(r) > 6 {
		t.Errorf("%d records, last %v", len(r), last)
	}
	g, _ := Open(root, "s-cap", Flows)
	g.Append("flow", nil)
	if n := len(records(t, filepath.Join(root, "s-cap", Flows))); n != len(r) {
		t.Error("a truncated log grew after reopening")
	}
	if g.Append(SessionEnd, nil); !g.Full() {
		t.Error("not full")
	}
	if r = records(t, filepath.Join(root, "s-cap", Flows)); r[len(r)-1]["type"] != SessionEnd {
		t.Error("the session's end is not on record")
	}
	h, _ := Open(root, "s-cap2", Events)
	h.max = 10 // the end itself is what would cross the cap
	if h.Append(SessionEnd, nil); records(t, filepath.Join(root, "s-cap2", Events))[0]["type"] != SessionEnd {
		t.Error("the session's end was replaced")
	}
}

// TestClip: what the agent chooses the length of does not make a record the host refuses, or fill
// the log quickly.
func TestClip(t *testing.T) {
	long := strings.Repeat("a", 60<<10)
	for _, l := range []string{`{"intercepted":true,"method":"GET","rule":"allow:x","path":"/` + long + `"}`, `{"sni":"` + long + `","port":443}`} {
		if _, rec, ok := Flow([]byte(l)); !ok || rec["clipped"] != true || len(fmt.Sprint(rec)) > 2*MaxField {
			t.Errorf("%v", rec)
		}
	}
	if _, rec, _ := BrokerEvent([]byte(`{"type":"refused","host":"h","path":"/` + long + `"}`)); rec["clipped"] != true {
		t.Errorf("%v", rec)
	}
	root := t.TempDir()
	f, _ := Open(root, "s-big", Events)
	f.Append("session_requested", map[string]any{"allow": strings.Split(strings.Repeat("example.com,", 9000), ","), "name": "n", "tier": 2})
	r := records(t, filepath.Join(root, "s-big", Events))
	if len(r) != 1 || r[0]["name"] != "n" || r[0]["tier"] != 2.0 || r[0]["clipped"] != true || r[0]["allow"] != nil {
		t.Errorf("%v", r)
	}
}

// TestTornLine: a write that failed part way does not swallow the next record.
func TestTornLine(t *testing.T) {
	root := t.TempDir()
	f, _ := Open(root, "s-torn", Events)
	f.Append("one", nil)
	p := filepath.Join(root, "s-torn", Events)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, append(b, `{"seq":2,"ty`...), 0o600)
	g, _ := Open(root, "s-torn", Events)
	g.Skip()
	g.Append("three", nil)
	b, _ = os.ReadFile(p)
	if ls := strings.Split(string(b), "\n"); len(ls) != 4 || !strings.Contains(ls[2], `"seq":3`) {
		t.Errorf("%q", b)
	}
}

func TestFlow(t *testing.T) {
	cases := map[string]string{
		`{"duration_ms":170,"flags":"-","port":443,"received":783,"sent":6933,"sni":"api.github.com","start":"T","upstream":"140.82.114.6:443"}`: "allowed",
		`{"port":443,"refused":true,"sni":"example.com","start":"T"}`:                                                                            "refused",
		`{"port":443,"refused":true,"sni":null,"start":"T"}`:                                                                                     "refused",
		`{"dependency":"db","duration_ms":20,"flags":"-","port":5432,"received":0,"sent":10,"start":"T"}`:                                        "dependency",
		`{"destination":"192.168.246.48:443","duration_ms":9,"flags":"-","received":40,"sent":40,"start":"T","upstream":"192.168.246.48:443"}`:   "allowed",
		`{"destination":"192.168.246.49:443","refused":true,"start":"T"}`:                                                                        "refused",
	}
	for line, want := range cases {
		typ, rec, ok := Flow([]byte(line))
		if !ok || typ != "flow" || rec["decision"] != want {
			t.Errorf("%s: %v %v", line, rec, ok)
		}
		if strings.Contains(line, "destination") && rec["destination"] == nil {
			t.Errorf("%s: no destination in %v", line, rec)
		}
		if _, has := rec["refused"]; has {
			t.Errorf("raw field kept: %v", rec)
		}
	}
	if _, _, ok := Flow([]byte("not json")); ok {
		t.Error("garbage accepted")
	}
	for line, want := range map[string]string{
		`{"authority":"api.github.com","intercepted":true,"method":"GET","path":"/zen","rule":"allow:6","status":200,"start":"T","x":"y"}`: "allowed",
		`{"intercepted":true,"method":"GET","path":"/a","rule":"default:forward","status":200}`:                                            "allowed",
		`{"intercepted":true,"method":"POST","path":"/o/r.git/git-receive-pack?token=s3cret","rule":"deny:0","status":403}`:                "refused",
		`{"intercepted":true,"method":"GET","path":"/u","rule":"default:refused","status":403}`:                                            "refused",
		`{"intercepted":true,"method":"GET","path":"/zen","rule":"misdirected","status":421}`:                                              "refused",
		`{"intercepted":true,"method":"GET","path":"/zen","rule":null,"status":404}`:                                                       "refused",
	} {
		typ, rec, ok := Flow([]byte(line))
		if !ok || typ != "request" || rec["decision"] != want {
			t.Errorf("%s: %s %v %v", line, typ, rec, ok)
		}
		if p, _ := rec["path"].(string); strings.Contains(p, "?") || rec["x"] != nil || rec["intercepted"] != nil {
			t.Errorf("kept more than allowed: %v", rec)
		}
	}
}

// TestFlowStart: a connection or request logged as it begins is a record of its own type.
func TestFlowStart(t *testing.T) {
	for l, want := range map[string]string{
		`{"log":"TcpUpstreamConnected","sni":"api.github.com","port":443,"sent":0,"received":0,"start":"T"}`:                                "flow_start map[port:443 sni:api.github.com start:T]",
		`{"log":"TcpConnectionEnd","sni":"api.github.com","port":443,"start":"T"}`:                                                          "flow map[decision:allowed port:443 sni:api.github.com start:T]",
		`{"log":"DownstreamStart","intercepted":true,"method":"GET","path":"/a?token=x","authority":"h","status":0,"rule":"-","start":"T"}`: "request_start map[authority:h method:GET path:/a start:T]",
	} {
		typ, rec, ok := Flow([]byte(l))
		if got := fmt.Sprint(typ, " ", rec); !ok || got != want {
			t.Errorf("%s\n got %s\nwant %s", l, got, want)
		}
	}
}

func TestTail(t *testing.T) {
	root := t.TempDir()
	flows, _ := Open(root, "s-tail", Flows)
	src := filepath.Join(t.TempDir(), "connections.log")
	os.WriteFile(src, []byte(`{"port":443,"refused":true,"sni":"a.com","start":"T"}`+"\n"+`{"port":443,"ref`), 0o600)
	off, err := Tail(src, 0, flows)
	if err != nil || off == 0 {
		t.Fatal(off, err)
	}
	// the partial line completes later
	fh, _ := os.OpenFile(src, os.O_APPEND|os.O_WRONLY, 0)
	fh.WriteString(`used":true,"sni":"b.com","start":"T"}` + "\n")
	fh.Close()
	if off, err = Tail(src, off, flows); err != nil {
		t.Fatal(err)
	}
	r := records(t, filepath.Join(root, "s-tail", Flows))
	if len(r) != 2 || r[1]["sni"] != "b.com" {
		t.Errorf("%v", r)
	}
	if off2, _ := Tail(src, off, flows); off2 != off || len(records(t, filepath.Join(root, "s-tail", Flows))) != 2 {
		t.Error("re-read old lines")
	}
}

func TestDrop(t *testing.T) {
	line := `[ 812.3] sbx s-net3 drop IN=vethc0e84413 OUT= MAC=4e:db SRC=10.200.0.2 DST=10.200.0.1 LEN=60 TOS=0x00 PROTO=TCP SPT=41000 DPT=22 WINDOW=64240 SYN`
	s, rec, ok := Drop(line)
	if !ok || s != "s-net3" || rec["rule"] != "drop" || rec["dst"] != "10.200.0.1" || rec["dpt"] != "22" || rec["proto"] != "TCP" {
		t.Errorf("%s %v %v", s, rec, ok)
	}
	if _, has := rec["out"]; has {
		t.Error("empty field kept")
	}
	if _, _, ok := Drop("audit: something else"); ok {
		t.Error("an unrelated line matched")
	}
}

func TestReadAfter(t *testing.T) {
	root := t.TempDir()
	f, _ := Open(root, "s-read", Events)
	for i := 0; i < 5; i++ {
		f.Append("e", map[string]any{"i": i})
	}
	b, err := ReadAfter(root, "s-read", Events, 2, 1<<20)
	if err != nil || strings.Count(string(b), "\n") != 3 || !strings.Contains(string(b), `"seq":3`) || strings.Contains(string(b), `"seq":2,`) {
		t.Errorf("%q %v", b, err)
	}
	if b, _ := ReadAfter(root, "s-read", Events, 0, 150); strings.Count(string(b), "\n") != 1 {
		t.Errorf("max bytes: %q", b)
	}
	if ss, _ := Sessions(root); len(ss) != 1 || ss[0] != "s-read" {
		t.Errorf("sessions %v", ss)
	}
	if _, err := ReadAfter(root, "../etc", Events, 0, 100); err == nil {
		t.Error("traversal")
	}
}

func TestFlowNoRequest(t *testing.T) {
	// a TLS connection to an intercepted name that closed before any request
	typ, rec, ok := Flow([]byte(`{"intercepted":true,"method":null,"path":null,"rule":null,"status":0,"flags":"DC","sni":"api.github.com"}`))
	if !ok || typ != "request" || rec["decision"] != "no_request" {
		t.Errorf("%s %v %v", typ, rec, ok)
	}
}

func TestBrokerEvent(t *testing.T) {
	for _, ty := range []string{"credential_injected", "credential_missing", "credential_reflection", "credential_rate_limited", "credential_quota_exhausted"} {
		if typ, _, ok := BrokerEvent([]byte(`{"type":"` + ty + `","ref":"gh"}`)); !ok || typ != ty {
			t.Errorf("%s dropped", ty)
		}
	}
	typ, rec, ok := BrokerEvent([]byte(`{"type":"credential_misuse","ref":"gh","host":"evil.com","method":"GET","path":"/x?t=sbxph_x","reason":"r","value":"v"}`))
	if !ok || typ != "credential_misuse" || rec["path"] != "/x" || rec["value"] != nil || rec["ref"] != "gh" {
		t.Errorf("%s %v %v", typ, rec, ok)
	}
	if typ, _, _ := BrokerEvent([]byte(`{"type":"refused"}`)); typ != "broker_refused" {
		t.Errorf("%s", typ)
	}
	for _, l := range []string{`{"type":"session_end"}`, `nope`, `{}`} {
		if _, _, ok := BrokerEvent([]byte(l)); ok {
			t.Errorf("%s accepted", l)
		}
	}
}

// TestLastSeq: the last record's sequence number, from the file's end; from the whole file when
// the end holds no record; 0 for none.
func TestLastSeq(t *testing.T) {
	root := t.TempDir()
	if n, err := LastSeq(root, "s-last", Flows); n != 0 || err != nil {
		t.Errorf("no file: %d %v", n, err)
	}
	f, _ := Open(root, "s-last", Flows)
	for i := 0; i < 3; i++ {
		f.Append("flow", nil)
	}
	if n, err := LastSeq(root, "s-last", Flows); n != 3 || err != nil {
		t.Errorf("short: %d %v", n, err)
	}
	// longer than the part read from the end
	pad := strings.Repeat("x", 1000)
	for i := 0; i < 2*tailBytes/1000; i++ {
		f.Append("flow", map[string]any{"pad": pad})
	}
	want := uint64(3 + 2*tailBytes/1000)
	if n, err := LastSeq(root, "s-last", Flows); n != want || err != nil {
		t.Errorf("long: %d %v, want %d", n, err, want)
	}
	// an end without a record (a torn write, junk): the whole file is read
	p := filepath.Join(root, "s-last", Flows)
	w, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	w.WriteString(strings.Repeat("y", tailBytes+10))
	w.Close()
	if n, err := LastSeq(root, "s-last", Flows); n != want || err != nil {
		t.Errorf("junk end: %d %v, want %d", n, err, want)
	}
	if _, err := LastSeq(root, "../etc", Flows); err == nil {
		t.Error("traversal")
	}
}

func TestDNSRefusal(t *testing.T) {
	typ, rec, ok := DNSRefusal([]byte(`{"start":"T","name":"a.evil.com","qtype":"TXT","src":"10.200.0.2","reason":"name not allowed","repeated":4,"extra":"x"}`))
	if !ok || typ != "dns_refused" || rec["decision"] != "refused" || rec["name"] != "a.evil.com" || rec["repeated"] != 4.0 || rec["extra"] != nil {
		t.Errorf("%s %v %v", typ, rec, ok)
	}
	if _, rec, ok := DNSRefusal([]byte(`{"start":"T","reason":"too many","unlisted":9}`)); !ok || rec["unlisted"] != 9.0 {
		t.Errorf("%v %v", rec, ok)
	}
	for _, l := range []string{"{}", "x", `{"start":"T"}`} {
		if _, _, ok := DNSRefusal([]byte(l)); ok {
			t.Errorf("%s made a record", l)
		}
	}
}
