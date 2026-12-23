package resolver

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// MaxNames is how many different refused names a session has written out per Window. Lookups are
// cheap to make and a full audit log ends the session, so past it names are only counted.
const (
	MaxNames = 200
	Window   = time.Minute
)

// Refusal is one line of the gateway's dns.log: a lookup the resolver refused, which is where an
// attempt to reach a name that is not allowed ends (there is no connection to log). sandboxd copies
// it into the session's flow log.
type Refusal struct {
	Start  string `json:"start"`
	Name   string `json:"name,omitempty"`
	Qtype  string `json:"qtype,omitempty"`
	Source string `json:"src,omitempty"` // the microVM that asked
	Reason string `json:"reason"`
	// Repeated is how many more times the same was asked within the window.
	Repeated int `json:"repeated,omitempty"`
	// Unlisted is how many refused lookups are told by this count alone.
	Unlisted int `json:"unlisted,omitempty"`
}

// Refusals writes refused lookups to W: each new one at once, its repeats as a count when the window
// ends. Every refused lookup is in some record.
type Refusals struct {
	W   io.Writer
	Now func() time.Time // nil: time.Now

	mu       sync.Mutex
	seen     map[Refusal]int
	unlisted int
}

func (r *Refusals) stamp() string {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	return now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func (r *Refusals) write(e Refusal) {
	e.Start = r.stamp()
	b, _ := json.Marshal(e)
	r.W.Write(append(b, '\n'))
}

// Add records one refused lookup. The query types of one name count as the same lookup: a client
// asks for A and AAAA together.
func (r *Refusals) Add(name string, qtype uint16, src, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := Refusal{Name: name, Source: src, Reason: reason}
	if n, ok := r.seen[k]; ok {
		r.seen[k] = n + 1
		return
	}
	if len(r.seen) >= MaxNames {
		r.unlisted++
		return
	}
	if r.seen == nil {
		r.seen = map[Refusal]int{}
	}
	r.seen[k] = 0
	k.Qtype = dns.Type(qtype).String()
	r.write(k)
}

// Flush ends the window: it writes the counts and starts a new one.
func (r *Refusals) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, n := range r.seen {
		if n > 0 {
			k.Repeated = n
			r.write(k)
		}
	}
	if r.unlisted > 0 {
		r.write(Refusal{Reason: "too many refused names to list", Unlisted: r.unlisted})
	}
	r.seen, r.unlisted = nil, 0
}
