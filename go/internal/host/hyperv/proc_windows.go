//go:build windows

package hyperv

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/hvlink"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/netd"
)

const (
	detachedProcess        = 0x00000008
	createBreakawayFromJob = 0x01000000
)

// privateDir makes dir this account's alone: its inherited permissions are replaced by full
// control for this account and for SYSTEM (Hyper-V's service), inherited by everything created in
// it. Go's file modes mean nothing on Windows, and OpenSSH refuses a private key that other
// accounts can read.
func privateDir(dir string) error {
	u, err := user.Current()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(u.Uid, "S-1-") {
		return fmt.Errorf("unexpected account id %q", u.Uid)
	}
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	out, err := exec.Command(icacls, dir, "/inheritance:r", "/grant:r", "*"+u.Uid+":(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// startNetd starts `sandbox __netd-hyperv DIR` detached from the CLI and its console, outside
// the CLI's job when the job allows it, so it outlives the terminal that started it.
func startNetd(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	lf, err := openLog(filepath.Join(dir, netdLog))
	if err != nil {
		return err
	}
	defer lf.Close()
	start := func(flags uint32) error {
		cmd := exec.Command(self, "__netd-hyperv", dir)
		cmd.Stdout, cmd.Stderr = lf, lf
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags, HideWindow: true}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	base := uint32(syscall.CREATE_NEW_PROCESS_GROUP | detachedProcess)
	if err := start(base | createBreakawayFromJob); err != nil {
		return start(base) // the job does not allow breaking away
	}
	return nil
}

// NetdMain is `sandbox __netd-hyperv DIR`: netd for the Hyper-V VM in DIR (~/.sandbox/vm/hyperv).
// It starts the VM, serves its link until the VM stops, and records its serial console.
func NetdMain(args []string) int {
	l := log.New(os.Stderr, "netd: ", log.LstdFlags)
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		l.Print("usage: __netd-hyperv DIR")
		return 2
	}
	dir := filepath.Clean(args[0])
	d, err := Open(filepath.Dir(dir), NewRunner(PowerShell))
	if err != nil {
		l.Print(err)
		return 1
	}
	if d.dir() != dir {
		l.Printf("%s is not this install's VM directory", dir)
		return 2
	}
	s, err := d.spec()
	if err != nil {
		l.Print(err)
		return 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := map[string]string{"SBX_ID": s.ID}
	sup := &netd.HyperVSupervisor{
		Dir: dir, ServiceID: hvlink.ServiceID(hvlink.Port), VMID: s.ID, GuestMAC: hvlink.GuestMAC, Log: l,
		StartVM: func() error {
			_, err := d.PS(ctx, prelude+`$v = Get-VM -Id $env:SBX_ID
if ($v.State -ne 'Running') { Start-VM -VM $v }`, env)
			if err == nil {
				go recordConsole(ctx, `\\.\pipe\`+s.Name+`-com1`, filepath.Join(dir, console))
			}
			return err
		},
		VMRunning: func() (bool, error) {
			st, err := d.vmState(ctx, s)
			if err != nil {
				return true, err
			}
			return st != "Off" && st != "Saved" && st != "Paused" && st != "missing", nil
		},
	}
	if err := sup.Run(ctx); err != nil {
		l.Print(err)
		return 1
	}
	return 0
}

// recordConsole appends the VM's serial console (Hyper-V's named pipe for COM1) to the console log
// while the VM runs.
func recordConsole(ctx context.Context, pipe, logPath string) {
	for ctx.Err() == nil {
		p, err := os.OpenFile(pipe, os.O_RDONLY, 0)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		if f, err := openLog(logPath); err == nil {
			io.Copy(f, io.LimitReader(p, maxLog))
			f.Close()
		}
		p.Close()
	}
}
