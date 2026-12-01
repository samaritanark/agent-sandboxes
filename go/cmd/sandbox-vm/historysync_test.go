package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/historysync"
)

const (
	oldKey = "0123456789abcdef"
	newKey = "fedcba9876543210"
)

func writeAt(t *testing.T, p, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readState(t *testing.T, store, base string, rekeys ...string) historysync.State {
	t.Helper()
	var out bytes.Buffer
	if err := historyState(store, base, os.Getuid(), rekeys, &out); err != nil {
		t.Fatal(err)
	}
	var st historysync.State
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestHistoryStateRekeys(t *testing.T) {
	store, base := t.TempDir(), filepath.Join(t.TempDir(), "base.json")
	old := filepath.Join(store, "claude", "tier2", oldKey)
	writeAt(t, filepath.Join(old, "projects", "-workspace", "a.jsonl"), "from the old key")
	writeAt(t, filepath.Join(old, "projects", "-workspace", "both.jsonl"), "old copy")
	writeAt(t, filepath.Join(store, "claude", "tier2", newKey, "projects", "-workspace", "both.jsonl"), "new copy")
	writeAt(t, filepath.Join(store, "codex", "tier3", oldKey, "s.jsonl"), "codex")
	os.Symlink("/etc", filepath.Join(old, "planted"))

	st := readState(t, store, base, oldKey+":"+newKey)
	var got []string
	for _, e := range st.Files {
		got = append(got, e.Path)
	}
	want := []string{"claude/tier2/" + newKey + "/projects/-workspace/a.jsonl", "claude/tier2/" + newKey + "/projects/-workspace/both.jsonl",
		"codex/tier3/" + newKey + "/s.jsonl"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("files %v, want %v", got, want)
	}
	if b, _ := os.ReadFile(filepath.Join(store, "claude", "tier2", newKey, "projects", "-workspace", "both.jsonl")); string(b) != "new copy" {
		t.Errorf("the new key's file was replaced: %q", b)
	}
	if _, err := os.Lstat(old); err == nil {
		t.Error("the old key's directory is left")
	}
	if len(st.Base) != 0 {
		t.Errorf("base %v", st.Base)
	}
	for _, bad := range []string{"x:y", oldKey + ":" + oldKey, oldKey, "../" + oldKey + ":" + newKey} {
		if err := historyState(store, base, os.Getuid(), []string{bad}, &bytes.Buffer{}); err == nil {
			t.Errorf("rekey %q accepted", bad)
		}
	}
}

func TestHistoryPutGetBase(t *testing.T) {
	store, baseFile := t.TempDir(), filepath.Join(t.TempDir(), "base.json")
	host := t.TempDir()
	writeAt(t, filepath.Join(host, "claude", "tier2", newKey, "a.jsonl"), "pushed")
	writeAt(t, filepath.Join(store, "claude", "tier2", newKey, "gone.jsonl"), "deleted on the host")
	hr, _ := os.OpenRoot(host)
	defer hr.Close()
	var tr bytes.Buffer
	if err := historysync.WriteTar(&tr, hr, []string{"claude/tier2/" + newKey + "/a.jsonl"}, []string{"claude/tier2/" + newKey + "/gone.jsonl"}); err != nil {
		t.Fatal(err)
	}
	res, err := historyPut(store, os.Getuid(), &tr)
	if err != nil || res.Written != 1 || res.Deleted != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	// get sends what it is asked for; an invalid name stops it
	var out bytes.Buffer
	if err := historyGet(store, strings.NewReader(`["claude/tier2/`+newKey+`/a.jsonl"]`), &out); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	dr, _ := os.OpenRoot(dst)
	defer dr.Close()
	if r, err := (historysync.Sink{Root: dr, UID: -1}).Apply(&out, false); err != nil || r.Written != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if err := historyGet(store, strings.NewReader(`["../../etc/passwd"]`), &bytes.Buffer{}); err == nil {
		t.Error("get sent a path outside the store")
	}
	// the base is recorded whole and read back; an invalid one is refused
	st := readState(t, store, baseFile)
	b, _ := json.Marshal(st.Files)
	if err := historyBase(baseFile, bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	if got := readState(t, store, baseFile).Base; len(got) != 1 || got[0] != st.Files[0] {
		t.Errorf("base %v", got)
	}
	if err := historyBase(baseFile, strings.NewReader(`[{"p":"/etc/passwd","s":1,"m":1}]`)); err == nil {
		t.Error("an invalid base was recorded")
	}
	// a corrupt base file reads as empty: nothing is then deleted
	os.WriteFile(baseFile, []byte("{"), 0o600)
	if got := readState(t, store, baseFile).Base; len(got) != 0 {
		t.Errorf("corrupt base read as %v", got)
	}
}

// TestHistoryEmptyBase: an empty base is recorded and reported as a list, never as null (the
// host refuses a State without one).
func TestHistoryEmptyBase(t *testing.T) {
	store, baseFile := t.TempDir(), filepath.Join(t.TempDir(), "base.json")
	for _, in := range []string{"[]", "null"} {
		if err := historyBase(baseFile, strings.NewReader(in)); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := historyState(store, baseFile, os.Getuid(), nil, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"base":[]`) || !strings.Contains(out.String(), `"files":[]`) {
			t.Errorf("%s: %s", in, out.String())
		}
	}
}
