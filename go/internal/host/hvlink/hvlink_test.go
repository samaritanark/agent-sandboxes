package hvlink

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestFrames: frames round-trip with their lengths; an empty, oversized, or cut-off frame is an
// error, not a short frame.
func TestFrames(t *testing.T) {
	var b bytes.Buffer
	for _, f := range [][]byte{{1}, bytes.Repeat([]byte{7}, 60), bytes.Repeat([]byte{9}, MaxFrame)} {
		if err := WriteFrame(&b, f); err != nil {
			t.Fatal(err)
		}
	}
	if b.Bytes()[0] != 1 || b.Bytes()[1] != 0 {
		t.Errorf("the length is not 16-bit little endian: % x", b.Bytes()[:2])
	}
	buf := make([]byte, MaxFrame)
	for _, want := range []int{1, 60, MaxFrame} {
		n, err := ReadFrame(&b, buf)
		if err != nil || n != want {
			t.Errorf("read %d, %v; want %d", n, err, want)
		}
	}
	if _, err := ReadFrame(&b, buf); err != io.EOF {
		t.Errorf("at the end: %v", err)
	}
	for _, f := range [][]byte{nil, make([]byte, MaxFrame+1)} {
		if err := WriteFrame(io.Discard, f); !errors.Is(err, ErrFrame) {
			t.Errorf("wrote a frame of %d bytes", len(f))
		}
	}
	// a frame past MaxFrame is refused even when the caller's buffer would hold it
	big := append([]byte{byte((MaxFrame + 1) & 0xff), byte((MaxFrame + 1) >> 8)}, make([]byte, MaxFrame+1)...)
	if _, err := ReadFrame(bytes.NewReader(big), make([]byte, 2*MaxFrame)); !errors.Is(err, ErrFrame) {
		t.Errorf("an oversized frame with room for it: %v", err)
	}
	for name, in := range map[string][]byte{"zero length": {0, 0}, "too long": {0xff, 0xff, 1}, "cut off": {5, 0, 1, 2}, "header only": {5, 0}} {
		if _, err := ReadFrame(bytes.NewReader(in), buf); err == nil || err == io.EOF {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestServiceID(t *testing.T) {
	if got := ServiceID(Port); got != "73627831-facb-11e6-bd58-64006a7986d3" {
		t.Errorf("%s", got)
	}
	if got := ServiceID(1024); got != "00000400-facb-11e6-bd58-64006a7986d3" { // gvisor-tap-vsock's default
		t.Errorf("%s", got)
	}
}

// TestImageAgrees: the image's network file for the link names the same interface and MAC.
func TestImageAgrees(t *testing.T) {
	b, err := os.ReadFile("../../../../image/mkosi.extra/usr/lib/systemd/network/20-sandbox-hvlink.network")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !regexp.MustCompile(`(?m)^Name=`+Interface+`$`).MatchString(s) || !strings.Contains(s, "\nMACAddress="+GuestMAC+"\n") {
		t.Errorf("the image's link file does not match:\n%s", s)
	}
}
