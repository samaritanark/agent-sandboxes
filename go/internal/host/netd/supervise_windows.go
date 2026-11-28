//go:build windows

package netd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
)

// errSharingViolation is ERROR_SHARING_VIOLATION: another process has the lock file open.
const errSharingViolation syscall.Errno = 32

// lock opens the directory's lock file with no sharing, which is Windows' exclusive lock: it is
// held while this process lives and released when it ends, however it ends.
func lock(dir string) (*os.File, error) {
	p := filepath.Join(dir, LockFile)
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, errSharingViolation) {
			return nil, ErrRunning
		}
		if errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	return os.NewFile(uintptr(h), p), nil
}

// ErrRunning is returned when the VM already has a supervisor.
var ErrRunning = errors.New("the sandbox VM's netd is already running")

// Running reports whether netd is alive under dir (it holds the lock).
func Running(dir string) (bool, error) {
	f, err := lock(dir)
	if errors.Is(err, ErrRunning) {
		return true, nil
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	f.Close()
	return false, nil
}

// HyperVSupervisor is netd for a Hyper-V VM (design 5.2.2, spike S3): the VM has no network
// adapter, and its only network is the Hyper-V socket its guest (sandbox-hvlink) connects to,
// served by the same Stack and Policy as the vfkit and qemu links. Hyper-V, not this process,
// runs the VM: netd starts it, serves its link, and ends when it stops. The guest reconnects
// after a reboot or a netd restart; each connection gets a fresh stack.
type HyperVSupervisor struct {
	Dir       string
	ServiceID string // the Hyper-V socket service the guest connects to (hvlink.ServiceID)
	VMID      string // the VM's id: a connection from any other VM is refused
	GuestMAC  string
	StartVM   func() error         // start the VM (a no-op when it is already running)
	VMRunning func() (bool, error) // whether the VM is still running
	Poll      time.Duration        // how often VMRunning is asked
	Log       *log.Logger
}

// Run serves the VM until it stops.
func (s *HyperVSupervisor) Run(ctx context.Context) error {
	if s.Log == nil {
		s.Log = log.New(os.Stderr, "netd: ", log.LstdFlags)
	}
	if s.Poll <= 0 {
		s.Poll = 2 * time.Second
	}
	lk, err := lock(s.Dir)
	if err != nil {
		return err
	}
	defer lk.Close()
	for _, f := range []string{SSHPortFile, PIDFile} {
		os.Remove(filepath.Join(s.Dir, f))
	}
	if err := writeFile(s.Dir, PIDFile, strconv.Itoa(os.Getpid())+"\n"); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	links, err := transport.Listen("vsock://" + s.ServiceID)
	if err != nil {
		return fmt.Errorf("listening on the Hyper-V socket %s (is it registered? sandbox install does that): %w", s.ServiceID, err)
	}
	defer links.Close()
	ssh, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ssh.Close()

	if err := s.StartVM(); err != nil {
		return fmt.Errorf("starting the VM: %w", err)
	}
	port := ssh.Addr().(*net.TCPAddr).Port
	if err := writeFile(s.Dir, SSHPortFile, strconv.Itoa(port)+"\n"); err != nil {
		return err
	}
	defer os.Remove(filepath.Join(s.Dir, SSHPortFile))
	s.Log.Printf("VM started; serving its link on the Hyper-V socket %s", s.ServiceID)

	// SSH connections go to the link being served now.
	var cur atomic.Pointer[handoff]
	go func() {
		for {
			c, err := ssh.Accept()
			if err != nil {
				return
			}
			h := cur.Load()
			if h == nil || !h.give(c) {
				c.Close()
			}
		}
	}()
	go func() {
		var active *handoff
		var activeConn net.Conn
		var stop context.CancelFunc
		for {
			c, err := links.Accept()
			if err != nil {
				if ctx.Err() == nil {
					s.Log.Printf("the Hyper-V socket listener failed: %v", err)
					cancel()
				}
				return
			}
			if s.VMID != "" && !strings.HasPrefix(strings.ToLower(c.RemoteAddr().String()), strings.ToLower(s.VMID)) {
				s.Log.Printf("refused a link connection from another VM (%s)", c.RemoteAddr())
				c.Close()
				continue
			}
			// the guest reconnected: the old link is over
			if stop != nil {
				stop()
				active.Close()
				activeConn.Close()
			}
			lctx, lstop := context.WithCancel(ctx)
			stop = lstop
			active, activeConn = newHandoff(ssh.Addr()), c
			cur.Store(active)
			s.Log.Printf("the guest connected (%s)", c.RemoteAddr())
			go func(c net.Conn, h *handoff, lctx context.Context) {
				defer lstop()
				defer c.Close()
				defer h.Close()
				ef := &EndpointsFile{Path: filepath.Join(s.Dir, EndpointsName)}
				st := &Stack{Policy: Policy{HostPrefixes: HostPrefixes, Declared: ef.Read}, GuestMAC: s.GuestMAC,
					Log: s.Log, Protocol: types.HyperKitProtocol}
				err := st.Serve(lctx, c, h)
				if lctx.Err() == nil {
					s.Log.Printf("the link ended: %v", err)
				}
			}(c, active, lctx)
		}
	}()

	t := time.NewTicker(s.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			running, err := s.VMRunning()
			if err != nil {
				s.Log.Printf("cannot read the VM's state: %v", err)
				continue
			}
			if !running {
				s.Log.Printf("the VM stopped")
				return nil
			}
		}
	}
}

// handoff is one link's view of the SSH listener: connections accepted on the real listener are
// handed to the link being served, and closing it ends that link's SSH forward only.
type handoff struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func newHandoff(addr net.Addr) *handoff {
	return &handoff{ch: make(chan net.Conn), done: make(chan struct{}), addr: addr}
}

func (h *handoff) give(c net.Conn) bool {
	select {
	case h.ch <- c:
		return true
	case <-h.done:
		return false
	}
}

func (h *handoff) Accept() (net.Conn, error) {
	select {
	case c := <-h.ch:
		return c, nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}

func (h *handoff) Close() error   { h.once.Do(func() { close(h.done) }); return nil }
func (h *handoff) Addr() net.Addr { return h.addr }

// WorkerMain is the vfkit and qemu drivers' worker; Hyper-V's netd serves its link in-process.
func WorkerMain([]string) int {
	fmt.Fprintln(os.Stderr, "sandbox netd's worker is not used on Windows")
	return 1
}
