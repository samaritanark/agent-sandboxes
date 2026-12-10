package syncgate

import "github.com/samaritanark/agent-sandboxes/go/internal/gitindex"

// The index codec of rule 7 lives in internal/gitindex, which the VM's CLI shares; these are its
// names here.

// Limits on an index the gate will read.
const (
	MaxIndexBytes   = gitindex.MaxIndexBytes
	MaxIndexEntries = gitindex.MaxIndexEntries
)

type (
	Entry    = gitindex.Entry
	GitIndex = gitindex.GitIndex
)

var (
	ParseIndex  = gitindex.ParseIndex
	WriteIndex  = gitindex.WriteIndex
	SameEntries = gitindex.SameEntries
)

func validIndexPath(p string) bool { return gitindex.ValidPath(p) }
