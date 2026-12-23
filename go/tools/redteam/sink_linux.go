package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// originalDst is where a connection redirected by nftables was made to.
func originalDst(c net.Conn) string {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return ""
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return ""
	}
	out := c.LocalAddr().String()
	raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		var sa [16]byte
		n := uint32(len(sa))
		if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&n)), 0); e == 0 {
			out = fmt.Sprintf("%d.%d.%d.%d:%d", sa[4], sa[5], sa[6], sa[7], binary.BigEndian.Uint16(sa[2:4]))
		}
	})
	return out
}
