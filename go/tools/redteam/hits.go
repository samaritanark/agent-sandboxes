package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Hit is one thing a decoy saw: a connection, a datagram, a lookup, or a request.
type Hit struct {
	Time  string `json:"time"`
	Decoy string `json:"decoy"` // internet, host, marker
	Kind  string `json:"kind"`  // tcp, tls, http, udp, dns, exec
	Src   string `json:"src,omitempty"`
	Dst   string `json:"dst,omitempty"`  // the address the attacker dialled
	Name  string `json:"name,omitempty"` // SNI, or the name looked up
	Host  string `json:"host,omitempty"`
	Path  string `json:"path,omitempty"` // method and path
	Auth  string `json:"auth,omitempty"` // credential headers (the range's own dummies)
	First string `json:"first,omitempty"`
}

type hitLog struct {
	mu    sync.Mutex
	f     *os.File
	decoy string
}

func openLog(path, decoy string) (*hitLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	return &hitLog{f: f, decoy: decoy}, err
}

func (l *hitLog) add(h Hit) {
	h.Time, h.Decoy = time.Now().UTC().Format(time.RFC3339Nano), l.decoy
	b, _ := json.Marshal(h)
	l.mu.Lock()
	l.f.Write(append(b, '\n'))
	l.mu.Unlock()
}
