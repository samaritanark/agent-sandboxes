package daemon

// The disk under the journal and the audit logs is the one the agents' workspaces are on, so an
// agent can fill it. sandboxd does not let a session run on where it could not record it: when
// little space is left it ends every session (which one took the space is not known), and it keeps
// a file whose space it gives back then, so that the end is recorded.

import (
	"context"
	"io"
	"maps"
	"os"
	"slices"
)

// MinFree is the space below which sessions end (a start needs twice as much); ReserveBytes is the
// size of ReserveFile.
const (
	MinFree      = 256 << 20
	ReserveBytes = 64 << 20
)

// low is whether less than n bytes are free.
func (d *Daemon) low(n uint64) bool {
	if d.Free == nil {
		return false
	}
	free, err := d.Free()
	if err != nil {
		d.logf("reading the free disk space: %v", err)
		return false
	}
	return free < n
}

// watchDisk ends every session when the disk is almost full: all of them are stopped before the
// reserve is given back, so none can take it.
func (d *Daemon) watchDisk(ctx context.Context) {
	if d.low(MinFree) {
		for _, id := range slices.Sorted(maps.Keys(d.live)) {
			d.logf("session %s: ending: the VM's disk is almost full", id)
			d.contain(ctx, id, "the sandbox VM's disk is almost full", false)
		}
	}
	if len(d.live) == 0 || !d.low(MinFree) {
		d.keepReserve()
	}
}

// keepReserve gives the reserve back on an almost full disk, and makes it again once there is room.
func (d *Daemon) keepReserve() {
	if d.ReserveFile == "" {
		return
	}
	if d.low(MinFree) {
		os.Remove(d.ReserveFile)
		return
	}
	if st, err := os.Stat(d.ReserveFile); err == nil && st.Size() == ReserveBytes || d.low(2*MinFree) {
		return
	}
	f, err := os.OpenFile(d.ReserveFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_, err = io.CopyN(f, zeros{}, ReserveBytes) // written, not a hole: it must hold the space
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		os.Remove(d.ReserveFile)
		d.logf("reserving disk space: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }
