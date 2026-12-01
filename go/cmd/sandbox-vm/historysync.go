package main

// The VM half of the agents' history sync (internal/historysync; owner decision 2026-11-30): the
// host keeps a copy of the VM's history store in ~/.sandbox/agent-history and exchanges changes
// with it around each run and resume, so the history follows the operator to any machine that
// syncs ~/.sandbox and outlives a rebuilt VM.
//
//	sandbox __history-state   prints the store's files and the base of the last exchange (JSON)
//	sandbox __history-put     applies a transfer (tar, deletions first) from the host
//	sandbox __history-get     sends the files named on stdin (a JSON array) as a tar
//	sandbox __history-base    records the base (a JSON array of entries) after an exchange
//
// The store is read and written through an os.Root, as root; what is written below a key
// directory is owned by the agent's user, as the launch makes it (historyDir).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/historysync"
)

const (
	historyStateCmd = "__history-state"
	historyPutCmd   = "__history-put"
	historyGetCmd   = "__history-get"
	historyBaseCmd  = "__history-base"
)

// HistoryBaseFile keeps the base, outside the store (no session mounts it).
const HistoryBaseFile = "/var/lib/sandbox/history-base.json"

// maxHistoryList bounds a list read from stdin or the base file.
const maxHistoryList = 64 << 20

func openStore(store string) (*os.Root, error) {
	if err := os.MkdirAll(store, 0o700); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(store); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", store)
	}
	return os.OpenRoot(store)
}

// historyState writes the store's State, after moving the history kept under each rekey's old
// key ("OLD:NEW", from the host: the repository set's key before and after the history followed
// the operator between machines) to its new one, for every agent and tier.
func historyState(store, baseFile string, uid int, rekeys []string, w io.Writer) error {
	root, err := openStore(store)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, rk := range rekeys {
		old, key, ok := strings.Cut(rk, ":")
		if !ok {
			return fmt.Errorf("bad rekey %q", rk)
		}
		if err := historysync.Rekey(root, old, key, uid); err != nil {
			return err
		}
	}
	files, err := historysync.Scan(root)
	if err != nil {
		return err
	}
	st := historysync.State{Files: files, Base: readBase(baseFile)}
	if st.Files == nil {
		st.Files = []historysync.Entry{}
	}
	return json.NewEncoder(w).Encode(st)
}

// readBase is the recorded base; a missing or unreadable one is empty (nothing is then deleted).
func readBase(baseFile string) []historysync.Entry {
	f, err := os.Open(baseFile)
	if err != nil {
		return []historysync.Entry{}
	}
	defer f.Close()
	var es []historysync.Entry
	if json.NewDecoder(io.LimitReader(f, maxHistoryList)).Decode(&es) != nil || es == nil || historysync.CheckEntries(es) != nil {
		return []historysync.Entry{}
	}
	return es
}

// historyPut applies the host's transfer on r.
func historyPut(store string, uid int, r io.Reader) (historysync.Result, error) {
	root, err := openStore(store)
	if err != nil {
		return historysync.Result{}, err
	}
	defer root.Close()
	return historysync.Sink{Root: root, UID: uid}.Apply(r, true)
}

// historyGet sends the files named on r.
func historyGet(store string, r io.Reader, w io.Writer) error {
	var paths []string
	if err := json.NewDecoder(io.LimitReader(r, maxHistoryList)).Decode(&paths); err != nil {
		return err
	}
	if len(paths) > historysync.MaxFiles {
		return errors.New("too many files")
	}
	root, err := openStore(store)
	if err != nil {
		return err
	}
	defer root.Close()
	return historysync.WriteTar(w, root, paths, nil)
}

// historyBase records the base read from r, replacing the old one whole.
func historyBase(baseFile string, r io.Reader) error {
	var es []historysync.Entry
	if err := json.NewDecoder(io.LimitReader(r, maxHistoryList)).Decode(&es); err != nil {
		return err
	}
	if err := historysync.CheckEntries(es); err != nil {
		return err
	}
	b, _ := json.Marshal(es)
	tmp := baseFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, baseFile)
}

// rekeyHistory is historysync.Rekey on the store (a launch's own move, should the host's exchange
// before it not have made it).
func rekeyHistory(store, old, key string, uid int) error {
	root, err := openStore(store)
	if err != nil {
		return err
	}
	defer root.Close()
	return historysync.Rekey(root, old, key, uid)
}
