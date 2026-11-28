package netd

import (
	"errors"
	"net"
	"testing"
	"time"
)

// TestHandoff: a link's SSH listener takes connections handed to it until it is closed; after
// that, a connection handed to it is refused (the caller closes it) and Accept ends, so a link
// that is over stops forwarding while the real listener stays open for the next.
func TestHandoff(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
	h := newHandoff(addr)
	if h.Addr() != addr {
		t.Error("addr")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := h.Accept()
		got <- c
	}()
	if !h.give(a) {
		t.Fatal("a live link refused a connection")
	}
	select {
	case c := <-got:
		if c != a {
			t.Error("another connection came out")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return the connection")
	}
	h.Close()
	h.Close() // twice is fine
	if h.give(b) {
		t.Error("a closed link took a connection")
	}
	if _, err := h.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close: %v", err)
	}
}
