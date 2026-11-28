// Command sandbox-hvlink is the sandbox VM's network link under Hyper-V (package hvlink, design
// 5.2.2): it connects to sandbox netd on the host over a Hyper-V socket (vsock CID 2, hvlink.Port)
// and carries Ethernet frames between that socket and the TAP interface hvlink.Interface, which
// systemd-networkd configures. The TAP interface stays while the socket is reconnected, so a
// restarted netd does not take the interface down.
//
// It uses the standard library only (design 5.1.1's third-party rule): the vsock connect and
// the TAP ioctl are raw system calls.
package main

import (
	"log"
	"os"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/hvlink"
)

const (
	afVsock       = 40 // AF_VSOCK
	vmaddrCIDHost = 2  // VMADDR_CID_HOST
	tunSetIff     = 0x400454ca
	iffTap        = 0x0002
	iffNoPI       = 0x1000
)

// sockaddrVM is struct sockaddr_vm.
type sockaddrVM struct {
	family    uint16
	reserved1 uint16
	port      uint32
	cid       uint32
	flags     uint8
	zero      [3]uint8
}

// dialHost connects to the host's vsock port.
func dialHost(port uint32) (*os.File, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	sa := sockaddrVM{family: afVsock, port: port, cid: vmaddrCIDHost}
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); e != 0 {
		syscall.Close(fd)
		return nil, e
	}
	return os.NewFile(uintptr(fd), "vsock"), nil
}

// openTap creates the TAP interface name (no packet information header: bare Ethernet frames).
func openTap(name string) (*os.File, error) {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var ifr [40]byte // struct ifreq: the name, then the flags
	copy(ifr[:15], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTap | iffNoPI
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tunSetIff, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		f.Close()
		return nil, e
	}
	return f, nil
}

func main() {
	log.SetFlags(0)
	tap, err := openTap(hvlink.Interface)
	if err != nil {
		log.Fatalf("sandbox-hvlink: cannot create %s: %v", hvlink.Interface, err)
	}
	var cur atomic.Pointer[os.File]
	go func() { // the guest's frames to the host; dropped while no connection is up
		buf := make([]byte, hvlink.MaxFrame)
		for {
			n, err := tap.Read(buf)
			if err != nil {
				log.Fatalf("sandbox-hvlink: reading %s: %v", hvlink.Interface, err)
			}
			if c := cur.Load(); c != nil {
				if err := hvlink.WriteFrame(c, buf[:n]); err != nil {
					c.Close()
				}
			}
		}
	}()
	for {
		c, err := dialHost(hvlink.Port)
		if err != nil {
			log.Printf("sandbox-hvlink: cannot reach sandbox netd on the host (vsock port %#x): %v", hvlink.Port, err)
			time.Sleep(time.Second)
			continue
		}
		log.Printf("sandbox-hvlink: connected to sandbox netd")
		cur.Store(c)
		buf := make([]byte, hvlink.MaxFrame)
		for {
			n, err := hvlink.ReadFrame(c, buf)
			if err != nil {
				log.Printf("sandbox-hvlink: the link to sandbox netd ended: %v", err)
				break
			}
			if _, err := tap.Write(buf[:n]); err != nil {
				log.Printf("sandbox-hvlink: writing to %s: %v", hvlink.Interface, err)
			}
		}
		cur.CompareAndSwap(c, nil)
		c.Close()
		time.Sleep(time.Second)
	}
}
