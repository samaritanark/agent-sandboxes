// Package hvlink is the sandbox VM's network link under Hyper-V (design 5.2.2, spike S3): the VM
// has no network adapter, and its only network is a Hyper-V socket to sandbox netd on the host.
// In the guest, sandbox-hvlink connects to the host on Port and carries Ethernet frames between
// that socket and a TAP interface; netd serves the other end with the same stack and policy as
// the vfkit and qemu links. Both ends use this package, so they cannot disagree on the port, the
// guest's address, or the framing.
//
// A frame on the socket is its length (16 bits, little endian) followed by the frame:
// gvisor-tap-vsock's "hyperkit" stream protocol without a handshake.
package hvlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Port is the vsock port the guest connects to on the host (CID 2). Hyper-V maps it to the
	// service ServiceID, which the driver registers once at install.
	Port uint32 = 0x73627831 // "sbx1"
	// Interface is the guest's TAP interface; the image's systemd-networkd file for it gives it
	// GuestMAC and asks netd's DHCP for its address.
	Interface = "sbxlink0"
	// GuestMAC is the guest's address on the link: netd's DHCP leases it the guest address.
	GuestMAC = "02:73:62:78:00:02"
	// MaxFrame bounds a frame: an Ethernet frame of the link's MTU (1500) with its header and a
	// VLAN tag, well within the 16-bit length.
	MaxFrame = 1522
)

// ServiceID is the Hyper-V socket service GUID for a vsock port: Linux's hv_sock connects to the
// host's service "<port>-facb-11e6-bd58-64006a7986d3".
func ServiceID(port uint32) string {
	return fmt.Sprintf("%08x-facb-11e6-bd58-64006a7986d3", port)
}

// ErrFrame is a frame that is empty or longer than MaxFrame.
var ErrFrame = errors.New("hvlink: a frame of an invalid length")

// WriteFrame writes one frame with its length.
func WriteFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > MaxFrame {
		return ErrFrame
	}
	b := make([]byte, 2+len(frame))
	binary.LittleEndian.PutUint16(b, uint16(len(frame)))
	copy(b[2:], frame)
	_, err := w.Write(b)
	return err
}

// ReadFrame reads one frame into buf (at least MaxFrame bytes) and returns its length.
func ReadFrame(r io.Reader, buf []byte) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	n := int(binary.LittleEndian.Uint16(h[:]))
	if n == 0 || n > MaxFrame || n > len(buf) {
		return 0, ErrFrame
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return n, nil
}
