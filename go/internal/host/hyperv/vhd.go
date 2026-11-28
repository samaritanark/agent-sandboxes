package hyperv

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"
)

// A fixed-size VHD is the raw disk followed by a 512-byte footer (Microsoft's VHD format
// specification), so the host binary makes one from a raw image with no conversion tool of its
// own; Hyper-V's Convert-VHD then makes the VHDX a Generation 2 VM needs.

const (
	sectorSize = 512
	// alignment pads a disk to a whole number of MiB, which Hyper-V's tools expect of a VHD.
	alignment = 1 << 20
)

// vhdEpoch is the VHD format's time zero.
var vhdEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// geometry is the specification's CHS calculation for a disk of size bytes.
func geometry(size int64) (cylinders uint16, heads, sectors uint8) {
	total := size / sectorSize
	if total > 65535*16*255 {
		total = 65535 * 16 * 255
	}
	var spt, h, cth int64
	if total >= 65535*16*63 {
		spt, h = 255, 16
		cth = total / spt
	} else {
		spt = 17
		cth = total / spt
		h = (cth + 1023) / 1024
		if h < 4 {
			h = 4
		}
		if cth >= h*1024 || h > 16 {
			spt, h = 31, 16
			cth = total / spt
		}
		if cth >= h*1024 {
			spt, h = 63, 16
			cth = total / spt
		}
	}
	return uint16(cth / h), uint8(h), uint8(spt)
}

// footer is a fixed VHD's footer for a disk of size bytes.
func footer(size int64, now time.Time, id [16]byte) []byte {
	f := make([]byte, sectorSize)
	copy(f[0:], "conectix")
	binary.BigEndian.PutUint32(f[8:], 2)           // features: reserved bit set
	binary.BigEndian.PutUint32(f[12:], 0x00010000) // format version 1.0
	binary.BigEndian.PutUint64(f[16:], ^uint64(0)) // data offset: none (fixed disk)
	binary.BigEndian.PutUint32(f[24:], uint32(now.Sub(vhdEpoch)/time.Second))
	copy(f[28:], "sbx ")                           // creator application
	binary.BigEndian.PutUint32(f[32:], 0x00010000) // creator version
	copy(f[36:], "Wi2k")                           // creator host OS
	binary.BigEndian.PutUint64(f[40:], uint64(size))
	binary.BigEndian.PutUint64(f[48:], uint64(size))
	c, h, s := geometry(size)
	binary.BigEndian.PutUint16(f[56:], c)
	f[58], f[59] = h, s
	binary.BigEndian.PutUint32(f[60:], 2) // disk type: fixed
	copy(f[68:], id[:])
	var sum uint32
	for _, b := range f {
		sum += uint32(b)
	}
	binary.BigEndian.PutUint32(f[64:], ^sum)
	return f
}

// writeVHD writes the disk read from r (n bytes) to dst as a fixed VHD, padded to a whole MiB.
func writeVHD(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, r)
	if err != nil {
		out.Close()
		return err
	}
	if n == 0 {
		out.Close()
		return fmt.Errorf("%s: an empty disk", dst)
	}
	size := (n + alignment - 1) / alignment * alignment
	if size > n {
		if _, err := out.Write(make([]byte, size-n)); err != nil {
			out.Close()
			return err
		}
	}
	var id [16]byte
	rand.Read(id[:])
	if _, err := out.Write(footer(size, time.Now(), id)); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// rawToVHD writes the raw disk image src to dst as a fixed VHD.
func rawToVHD(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeVHD(dst, in)
}
