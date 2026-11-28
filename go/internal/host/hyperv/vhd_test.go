package hyperv

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFooter: the footer's fields, and its checksum (the one's complement of the byte sum with
// the checksum field zero), as the VHD specification has them.
func TestFooter(t *testing.T) {
	var id [16]byte
	copy(id[:], "0123456789abcdef")
	f := footer(4<<20, time.Date(2000, 1, 1, 0, 1, 40, 0, time.UTC), id)
	if len(f) != 512 || string(f[:8]) != "conectix" || binary.BigEndian.Uint64(f[16:]) != ^uint64(0) ||
		binary.BigEndian.Uint32(f[24:]) != 100 || binary.BigEndian.Uint64(f[40:]) != 4<<20 || binary.BigEndian.Uint64(f[48:]) != 4<<20 ||
		binary.BigEndian.Uint32(f[60:]) != 2 || !bytes.Equal(f[68:84], id[:]) {
		t.Fatalf("fields: % x", f[:96])
	}
	var sum uint32
	for i, b := range f {
		if i < 64 || i >= 68 {
			sum += uint32(b)
		}
	}
	if got := binary.BigEndian.Uint32(f[64:]); got != ^sum {
		t.Errorf("checksum %08x, want %08x", got, ^sum)
	}
}

// TestGeometry: the specification's examples of its CHS calculation.
func TestGeometry(t *testing.T) {
	for _, c := range []struct {
		size    int64
		c       uint16
		h, s    uint8
		comment string
	}{
		{4 << 20, 120, 4, 17, "a small disk"},
		{8 << 30, 16644, 16, 63, "8 GiB"},
		{128 << 30, 65535, 16, 255, "past the CHS limit"},
	} {
		if cy, h, s := geometry(c.size); cy != c.c || h != c.h || s != c.s {
			t.Errorf("%s: %d/%d/%d, want %d/%d/%d", c.comment, cy, h, s, c.c, c.h, c.s)
		}
	}
}

// TestRawToVHD: the disk is copied, padded to a whole MiB, and followed by its footer; qemu-img
// reads it as a VHD of that size where it is installed.
func TestRawToVHD(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "disk.raw")
	os.WriteFile(raw, bytes.Repeat([]byte{0xab}, 3*512+100), 0o600)
	vhd := filepath.Join(dir, "disk.vhd")
	if err := rawToVHD(vhd, raw); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(vhd)
	if len(b) != alignment+512 || b[0] != 0xab || b[3*512+100] != 0 || string(b[alignment:alignment+8]) != "conectix" {
		t.Errorf("layout: %d bytes", len(b))
	}
	if err := rawToVHD(vhd, raw); err == nil {
		t.Error("an existing file was overwritten")
	}
	os.WriteFile(filepath.Join(dir, "empty"), nil, 0o600)
	if err := rawToVHD(filepath.Join(dir, "e.vhd"), filepath.Join(dir, "empty")); err == nil {
		t.Error("an empty disk was written")
	}
	if q, err := exec.LookPath("qemu-img"); err == nil {
		out, err := exec.Command(q, "info", "-f", "vpc", vhd).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "virtual size: 1 MiB") {
			t.Errorf("qemu-img: %v\n%s", err, out)
		}
	}
}
