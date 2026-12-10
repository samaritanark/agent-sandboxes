// Package auditpull is the host half of the session audit trail (design 5.1.5, 5.12): a pull the
// host starts, typed and validated, into a fixed place (~/.sandbox/logs/<session>/). The VM's
// records are untrusted: each line must be one JSON object for the session it was asked about, with
// a sequence number, under a size cap; records the host already holds are never rewritten, and a
// jump in the sequence is recorded on the host as an audit_gap (in gaps.jsonl, which only the host
// writes).
package auditpull

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The VM side's hidden commands (cmd/sandbox-vm) and files (sandboxd/auditlog).
const (
	VMSessions = "__audit-sessions"
	VMHeads    = "__audit-heads" // each session and its files' last sequence numbers, in Files' order
	VMRead     = "__audit-read"
	Gaps       = "gaps.jsonl"
	// MaxRead is one round's output; MaxLine one record; MaxFile a host file's size.
	MaxRead = 8 << 20
	MaxLine = 64 << 10
	MaxFile = 256 << 20
)

// Files are the session logs pulled.
var Files = []string{"events.jsonl", "flows.jsonl"}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)

// Runner runs a command in the VM and returns its output, at most max bytes.
type Runner func(ctx context.Context, argv []string, max int) ([]byte, error)

// Report is what one pull did.
type Report struct {
	Records int
	Gaps    int
	Refused []string // lines (by session and file) that failed validation
}

// lastSeq is the highest sequence number in a host file.
func lastSeq(path string) (uint64, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	st, _ := f.Stat()
	var last uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, MaxLine), MaxLine+1)
	for sc.Scan() {
		var r struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Seq > last {
			last = r.Seq
		}
	}
	return last, st.Size(), nil
}

func appendLine(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Pull fetches every session's new records into dest (~/.sandbox/logs). It asks the VM for each
// log's last sequence number first, in one round trip, and reads only the logs that are ahead of
// the host's copy; an image without that command (VMHeads) has each log read.
func Pull(ctx context.Context, run Runner, vmCommand, dest string, now func() time.Time) (Report, error) {
	var rep Report
	heads, herr := run(ctx, []string{vmCommand, VMHeads}, 1<<20)
	if herr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(heads)), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			if len(f) != 1+len(Files) || !idRE.MatchString(f[0]) {
				rep.Refused = append(rep.Refused, "session line "+strconv.Quote(line))
				continue
			}
			for i, name := range Files {
				vmLast, err := strconv.ParseUint(f[1+i], 10, 64)
				if err != nil {
					rep.Refused = append(rep.Refused, "session line "+strconv.Quote(line))
					break
				}
				if err := pullIfBehind(ctx, run, vmCommand, dest, f[0], name, vmLast, now, &rep); err != nil {
					return rep, fmt.Errorf("%s/%s: %w", f[0], name, err)
				}
			}
		}
		return rep, nil
	}
	out, err := run(ctx, []string{vmCommand, VMSessions}, 1<<20)
	if err != nil {
		return rep, fmt.Errorf("listing the VM's session logs: %w", err)
	}
	for _, s := range strings.Fields(string(out)) {
		if !idRE.MatchString(s) {
			rep.Refused = append(rep.Refused, "session name "+strconv.Quote(s))
			continue
		}
		dir := filepath.Join(dest, s)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return rep, err
		}
		for _, name := range Files {
			if err := pullFile(ctx, run, vmCommand, dir, s, name, now, &rep); err != nil {
				return rep, fmt.Errorf("%s/%s: %w", s, name, err)
			}
		}
	}
	return rep, nil
}

// pullIfBehind pulls one log when the VM's last sequence number is past the host's. A VM that
// reports too low a number withholds records, which it could do by not returning them anyway.
func pullIfBehind(ctx context.Context, run Runner, vmCommand, dest, session, name string, vmLast uint64, now func() time.Time, rep *Report) error {
	dir := filepath.Join(dest, session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return errors.New("the host log is not a regular file")
	}
	hostLast, _, err := lastSeq(path)
	if err != nil {
		return err
	}
	if vmLast <= hostLast {
		return nil
	}
	return pullFile(ctx, run, vmCommand, dir, session, name, now, rep)
}

func pullFile(ctx context.Context, run Runner, vmCommand, dir, session, name string, now func() time.Time, rep *Report) error {
	path := filepath.Join(dir, name)
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return errors.New("the host log is not a regular file")
	}
	last, size, err := lastSeq(path)
	if err != nil {
		return err
	}
	for size < MaxFile {
		out, err := run(ctx, []string{vmCommand, VMRead, session, name, strconv.FormatUint(last, 10)}, MaxRead)
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(out)) == 0 {
			return nil
		}
		progressed := false
		for _, line := range bytes.Split(bytes.TrimRight(out, "\n"), []byte("\n")) {
			var rec map[string]any
			if len(line) > MaxLine || json.Unmarshal(line, &rec) != nil {
				rep.Refused = append(rep.Refused, session+"/"+name+": not a JSON record")
				continue
			}
			seq, ok := rec["seq"].(float64)
			typ, ok2 := rec["type"].(string)
			if !ok || !ok2 || typ == "" || rec["session"] != session || seq != float64(uint64(seq)) || seq < 1 {
				rep.Refused = append(rep.Refused, session+"/"+name+": a record without its session, sequence, or type")
				continue
			}
			n := uint64(seq)
			if n <= last {
				continue // held already: never rewritten
			}
			if n != last+1 {
				gap, _ := json.Marshal(map[string]any{"type": "audit_gap", "session": session, "file": name,
					"missing_from": last + 1, "missing_to": n - 1, "time": now().UTC().Format(time.RFC3339Nano)})
				if err := appendLine(filepath.Join(dir, Gaps), gap); err != nil {
					return err
				}
				rep.Gaps++
			}
			clean, _ := json.Marshal(rec) // one line, re-encoded by the host
			if err := appendLine(path, clean); err != nil {
				return err
			}
			size += int64(len(clean)) + 1
			last, progressed = n, true
			rep.Records++
		}
		// another round only if this one was cut off by the size limit
		if !progressed || len(out) < MaxRead-MaxLine {
			return nil
		}
	}
	return nil
}
