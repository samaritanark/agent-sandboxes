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
	v6 := false
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok && la.IP.To4() == nil {
		v6 = true
	}
	raw.Control(func(fd uintptr) {
		const soOriginalDst = 80 // SO_ORIGINAL_DST, and IP6T_SO_ORIGINAL_DST for IPv6
		var sa [28]byte          // a sockaddr_in6, which also holds a sockaddr_in
		n := uint32(len(sa))
		level := syscall.IPPROTO_IP
		if v6 {
			level = syscall.IPPROTO_IPV6
		}
		if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(level), soOriginalDst,
			uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&n)), 0); e == 0 {
			port := binary.BigEndian.Uint16(sa[2:4])
			if v6 {
				out = net.JoinHostPort(net.IP(sa[8:24]).String(), fmt.Sprint(port))
			} else {
				out = fmt.Sprintf("%d.%d.%d.%d:%d", sa[4], sa[5], sa[6], sa[7], port)
			}
		}
	})
	return out
}
