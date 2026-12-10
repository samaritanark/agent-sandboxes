// Package auditlog is the in-VM half of each session's audit trail (design 5.12): append-only JSON
// lines under /var/lib/sandbox/logs/<session>/, which the host pulls (5.1.5). Every record carries
// the session ID and a monotonic sequence number per file, so the host can record any gap as an
// audit_gap event. Files are capped: past the cap one audit_truncated record is written and
// nothing more, so a session cannot fill the VM's disk through its own log.
//
// Records never hold credential values or placeholders, query strings, or headers; the gateway's
// connection log they are made from carries none (envoyconf), and sandboxd's own records name
// bindings by reference and host only.
package auditlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Root is where session logs live in the VM.
const Root = "/var/lib/sandbox/logs"

// MaxFileBytes caps one log file.
const MaxFileBytes = 64 << 20

// The files of a session log.
const (
	Events = "events.jsonl" // sandboxd's records: lifecycle, dependencies, link drops
	Flows  = "flows.jsonl"  // the gateway's connections (replaces v2's Hubble flows.json)
)

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)

// File is one append-only log file.
type File struct {
	path    string
	session string
	max     int64

	mu        sync.Mutex
	seq       uint64
	size      int64
	truncated bool
	now       func() time.Time
}

// Open opens (creating) a session's log file, continuing its sequence after the last record.
func Open(root, session, name string) (*File, error) {
	if !idRE.MatchString(session) {
		return nil, fmt.Errorf("auditlog: invalid session id %q", session)
	}
	if name != Events && name != Flows {
		return nil, fmt.Errorf("auditlog: unknown file %q", name)
	}
	dir := filepath.Join(root, session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f := &File{path: filepath.Join(dir, name), session: session, max: MaxFileBytes, now: func() time.Time { return time.Now().UTC() }}
	r, err := os.Open(f.path)
	if err == nil {
		defer r.Close()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var rec struct {
				Seq  uint64 `json:"seq"`
				Type string `json:"type"`
			}
			if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Seq > f.seq {
				f.seq = rec.Seq
			}
			f.truncated = f.truncated || rec.Type == "audit_truncated"
			f.size += int64(len(sc.Bytes())) + 1
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("auditlog: reading %s: %w", f.path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return f, nil
}

// Append writes one record of type typ with fields. The session, sequence number, time, and type
// are added; a field may not use those names.
func (f *File) Append(typ string, fields map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.truncated {
		return nil
	}
	rec := map[string]any{}
	for k, v := range fields {
		rec[k] = v
	}
	f.seq++
	rec["seq"], rec["session"], rec["time"], rec["type"] = f.seq, f.session, f.now().Format(time.RFC3339Nano), typ
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if f.size+int64(len(b))+1 > f.max {
		f.truncated = true
		b, _ = json.Marshal(map[string]any{"seq": f.seq, "session": f.session, "time": f.now().Format(time.RFC3339Nano),
			"type": "audit_truncated", "limit_bytes": f.max})
	}
	w, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	f.size += int64(len(b)) + 1
	return nil
}

// Sessions lists the sessions that have a log.
func Sessions(root string) ([]string, error) {
	ents, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && idRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// tailBytes is how much of a log's end LastSeq reads to find its last record (several of the
// largest records the host accepts).
const tailBytes = 256 << 10

// LastSeq is the sequence number of a session file's last record, 0 when it has none (or no file):
// the host compares it with the last it holds and reads the file only when it is behind, so a
// pull does not cost a round trip per session (sequence numbers only grow within a file). It reads
// the file's end, and the whole file only when the end holds no record.
func LastSeq(root, session, name string) (uint64, error) {
	if !idRE.MatchString(session) || (name != Events && name != Flows) {
		return 0, fmt.Errorf("auditlog: invalid session or file")
	}
	r, err := os.Open(filepath.Join(root, session, name))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer r.Close()
	st, err := r.Stat()
	if err != nil {
		return 0, err
	}
	last := func(b []byte, partial bool) (uint64, bool) {
		lines := bytes.Split(b, []byte("\n"))
		if partial {
			lines = lines[1:] // the first line may begin before the part read
		}
		for i := len(lines) - 1; i >= 0; i-- {
			var rec struct {
				Seq uint64 `json:"seq"`
			}
			if json.Unmarshal(lines[i], &rec) == nil && rec.Seq > 0 {
				return rec.Seq, true
			}
		}
		return 0, false
	}
	if off := st.Size() - tailBytes; off > 0 {
		b := make([]byte, tailBytes)
		n, err := r.ReadAt(b, off)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if seq, ok := last(b[:n], true); ok {
			return seq, nil
		}
		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
	}
	var seq uint64 // the whole file: a short one, or an end without a record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if s, ok := last(sc.Bytes(), false); ok && s > seq {
			seq = s
		}
	}
	return seq, sc.Err()
}

// ReadAfter returns a session file's records with a sequence number above after, whole lines only,
// at most max bytes (the host pulls in rounds).
func ReadAfter(root, session, name string, after uint64, max int) ([]byte, error) {
	if !idRE.MatchString(session) || (name != Events && name != Flows) {
		return nil, fmt.Errorf("auditlog: invalid session or file")
	}
	r, err := os.Open(filepath.Join(root, session, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []byte
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var rec struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Seq <= after {
			continue
		}
		if len(out)+len(sc.Bytes())+1 > max {
			break
		}
		out = append(append(out, sc.Bytes()...), '\n')
	}
	return out, sc.Err()
}
