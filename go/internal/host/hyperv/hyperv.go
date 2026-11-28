// Package hyperv is the VM driver for Windows (design 5.2.2; spike S3, 2026-11-28): the appliance
// runs as a Generation 2 Hyper-V VM with nested virtualization, so Kata's microVMs run inside it
// as they do under vfkit and qemu. The VM has no network adapter: its only network is a Hyper-V
// socket to sandbox netd (package hvlink, netd.HyperVSupervisor), which applies the same stack
// and host-reach policy as the other drivers. Its system and state disks are separate VHDX files,
// so sandbox upgrade replaces the system disk and keeps the state, as it does elsewhere.
//
// Hyper-V is driven with its PowerShell module. Every value a script needs reaches it as an
// environment variable, never as script text, so no path or name can change what a script does.
package hyperv

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/hvlink"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/netd"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/seedimg"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/sizing"
)

// Kind is the driver's name and its directory under the VM state directory.
const Kind = "hyperv"

// The VM directory's files (~/.sandbox/vm/hyperv); Hyper-V keeps the VM's own configuration there.
const (
	vmConfig   = "vm.json" // written last by Create: its presence means the VM exists
	systemDisk = "system.vhdx"
	// Hyper-V's tools take a disk's format from its extension, so every disk ends in .vhdx.
	prevDisk   = "system-prev.vhdx" // the system disk before the last upgrade, for rolling back
	nextDisk   = "system-next.vhdx" // an upgrade's new system disk while it is made
	stateDisk  = "state.vhdx"       // everything sandbox upgrade keeps
	seedDisk   = "seed.vhdx"        // the cloud-init NoCloud seed (FAT, label CIDATA)
	console    = "console.log"
	netdLog    = "netd.log"
	keyRecord  = "ssh_host_key.pub" // the guest's pinned SSH host key, under the VM state directory
	toolRecord = Kind + ".path"     // the PowerShell the driver runs, recorded by install
)

// systemDiskGiB is the system disk's size: the image grows its root partition to fill it on first
// boot; the state lives on the state disk.
const systemDiskGiB = 8

// Grace is how long the guest gets to shut down before it is turned off.
const Grace = time.Minute

// PowerShell is Windows PowerShell's fixed path: never looked up on PATH.
var PowerShell = filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)

// Runner runs a PowerShell script with env added to its environment and returns its output.
type Runner func(ctx context.Context, script string, env map[string]string) (string, error)

// vmSpec is vm.json.
type vmSpec struct {
	Name      string `json:"name"`
	ID        string `json:"id"` // Hyper-V's VMId
	CPUs      int    `json:"cpus"`
	MemoryMiB int    `json:"memoryMiB"`
}

var (
	nameRE = regexp.MustCompile(`^sandbox-[0-9a-f]{12}$`)
	idRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Driver drives the one Hyper-V VM of this install.
type Driver struct {
	StateDir string // ~/.sandbox/vm
	Self     string // this binary, which runs as `__netd-hyperv`
	PS       Runner
	// Detach starts netd for the VM, detached from the CLI (startNetd outside tests).
	Detach func(dir string) error
}

func (d *Driver) dir() string { return filepath.Join(d.StateDir, Kind) }

// Recorded reports whether install chose this driver.
func Recorded(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, toolRecord))
	return err == nil
}

// encode is a script as -EncodedCommand takes it: UTF-16LE, base64.
func encode(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// prelude stops a script at its first error and keeps progress output out of its result.
const prelude = "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n"

// serviceKey is where Hyper-V looks up the socket services a guest may connect to.
const serviceKey = `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\`

// Record checks that this account can use Hyper-V and registers the VM's network service (the
// Hyper-V socket the guest's link connects to), then records the driver. Registering it writes to
// HKLM, so the first install runs from an administrator terminal.
func Record(ctx context.Context, stateDir string, ps Runner) error {
	if _, err := ps(ctx, prelude+"Get-VMHost | Out-Null", nil); err != nil {
		return fmt.Errorf("this account cannot use Hyper-V: turn on Hyper-V (Pro or Enterprise), and add yourself to the Hyper-V Administrators group or run from an administrator terminal: %w", err)
	}
	script := prelude + `$k = '` + serviceKey + `' + $env:SBX_SERVICE
if (-not (Test-Path $k)) {
  New-Item -Path $k -Force | Out-Null
  New-ItemProperty -Path $k -Name ElementName -Value 'sandbox netd (agent-sandboxes)' -PropertyType String -Force | Out-Null
}`
	if _, err := ps(ctx, script, map[string]string{"SBX_SERVICE": hvlink.ServiceID(hvlink.Port)}); err != nil {
		return fmt.Errorf("registering the VM's network service with Hyper-V needs an administrator terminal once (run sandbox install from one): %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	// before any key or disk is written in it
	if err := privateDir(stateDir); err != nil {
		return fmt.Errorf("making %s private: %w", stateDir, err)
	}
	return os.WriteFile(filepath.Join(stateDir, toolRecord), []byte(PowerShell+"\n"), 0o600)
}

// Open opens the recorded driver.
func Open(stateDir string, ps Runner) (*Driver, error) {
	if !Recorded(stateDir) {
		return nil, driver.ErrNotCreated
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &Driver{StateDir: stateDir, Self: self, PS: ps, Detach: startNetd}, nil
}

func (d *Driver) Name() string { return Kind }

func (d *Driver) spec() (vmSpec, error) {
	var s vmSpec
	b, err := os.ReadFile(filepath.Join(d.dir(), vmConfig))
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", vmConfig, err)
	}
	if !nameRE.MatchString(s.Name) || !idRE.MatchString(s.ID) || s.CPUs < 1 || s.MemoryMiB < 512 {
		return s, fmt.Errorf("%s: invalid VM settings", vmConfig)
	}
	return s, nil
}

// vmState is Hyper-V's state of the VM ("Running", "Off", ...), or "missing".
func (d *Driver) vmState(ctx context.Context, s vmSpec) (string, error) {
	out, err := d.PS(ctx, prelude+`$v = Get-VM -Id $env:SBX_ID -ErrorAction SilentlyContinue
if ($v) { $v.State.ToString() } else { 'missing' }`, map[string]string{"SBX_ID": s.ID})
	return strings.TrimSpace(out), err
}

func (d *Driver) Status(ctx context.Context) (driver.State, error) {
	if _, err := os.Stat(filepath.Join(d.dir(), vmConfig)); errors.Is(err, os.ErrNotExist) {
		return driver.NotCreated, nil
	}
	s, err := d.spec()
	if err != nil {
		return driver.Broken, nil
	}
	st, err := d.vmState(ctx, s)
	if err != nil {
		return driver.Broken, err
	}
	switch st {
	case "Off", "Saved", "Paused":
		return driver.Stopped, nil
	case "missing":
		return driver.Broken, nil
	}
	return driver.Running, nil
}

// isRawGPT reports whether p is a raw disk with a GPT header.
func isRawGPT(p string) (bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head := make([]byte, 520)
	if _, err := io.ReadFull(f, head); err != nil {
		return false, nil
	}
	return string(head[512:520]) == "EFI PART", nil
}

// toVHDX makes the VHDX dst from the raw disk image src, sized to at least sizeBytes (0 keeps the
// image's size).
func (d *Driver) toVHDX(ctx context.Context, dst, src string, sizeBytes int64) error {
	vhd := dst + ".vhd"
	os.Remove(vhd)
	if err := rawToVHD(vhd, src); err != nil {
		return err
	}
	defer os.Remove(vhd)
	return d.vhdToVHDX(ctx, dst, vhd, sizeBytes)
}

func (d *Driver) vhdToVHDX(ctx context.Context, dst, vhd string, sizeBytes int64) error {
	script := prelude + `Convert-VHD -Path $env:SBX_SRC -DestinationPath $env:SBX_DST -VHDType Dynamic
if ([int64]$env:SBX_SIZE -gt (Get-VHD -Path $env:SBX_DST).Size) { Resize-VHD -Path $env:SBX_DST -SizeBytes ([int64]$env:SBX_SIZE) }`
	_, err := d.PS(ctx, script, map[string]string{"SBX_SRC": vhd, "SBX_DST": dst, "SBX_SIZE": fmt.Sprint(sizeBytes)})
	return err
}

func (d *Driver) Create(ctx context.Context, img driver.ImageRef, res driver.Resources, seed driver.SeedConfig) error {
	if st, err := d.Status(ctx); err != nil {
		return err
	} else if st != driver.NotCreated {
		return errors.New("the sandbox VM already exists")
	}
	if !filepath.IsAbs(img.Path) {
		return fmt.Errorf("image path must be absolute: %q", img.Path)
	}
	if ok, err := isRawGPT(img.Path); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%s is not a raw disk image with a GPT partition table, which the hyperv driver needs", img.Path)
	}
	if res.CPUs < 1 || res.MemoryMiB < 512 || res.DiskGiB < 1 {
		return fmt.Errorf("invalid VM resources %+v", res)
	}
	id := make([]byte, 6)
	rand.Read(id)
	spec := vmSpec{Name: "sandbox-" + hex.EncodeToString(id), CPUs: res.CPUs, MemoryMiB: res.MemoryMiB}
	user, meta, err := driver.NoCloud(seed, spec.Name)
	if err != nil {
		return err
	}
	seedImg, err := seedimg.Write(map[string][]byte{"user-data": user, "meta-data": meta})
	if err != nil {
		return err
	}
	dir := d.dir()
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil { // the remains of a failed create
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			d.PS(context.Background(), prelude+`Get-VM -Name $env:SBX_NAME -ErrorAction SilentlyContinue | Remove-VM -Force`,
				map[string]string{"SBX_NAME": spec.Name})
			os.RemoveAll(dir)
		}
	}()
	// The pin comes first: nothing may connect to the guest before its key is recorded.
	if err := os.WriteFile(filepath.Join(d.StateDir, keyRecord), []byte(strings.TrimSpace(seed.HostKeyPublic)+"\n"), 0o600); err != nil {
		return err
	}
	seedVHD := filepath.Join(dir, seedDisk+".vhd")
	if err := writeVHD(seedVHD, strings.NewReader(string(seedImg))); err != nil {
		return err
	}
	err = d.vhdToVHDX(ctx, filepath.Join(dir, seedDisk), seedVHD, 0)
	os.Remove(seedVHD)
	if err != nil {
		return fmt.Errorf("making the seed disk: %w", err)
	}
	if err := d.toVHDX(ctx, filepath.Join(dir, systemDisk), img.Path, systemDiskGiB<<30); err != nil {
		return fmt.Errorf("making the system disk from the image: %w", err)
	}
	// The VM: no network adapter (netd's Hyper-V socket is its only network), nested
	// virtualization for Kata, static memory (which nested virtualization needs), no checkpoints,
	// Secure Boot off (the image's boot loader is not signed by Microsoft's UEFI CA), and no
	// Guest Service Interface (host-to-guest file copy; 5.2.5: no host integration).
	script := prelude + `$d = $env:SBX_DIR
New-VHD -Path (Join-Path $d 'state.vhdx') -SizeBytes ([int64]$env:SBX_STATE_BYTES) -Dynamic | Out-Null
$vm = New-VM -Name $env:SBX_NAME -Generation 2 -MemoryStartupBytes ([int64]$env:SBX_MEM_BYTES) -NoVHD -Path $d
Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
Set-VMProcessor -VM $vm -Count ([int]$env:SBX_CPUS) -ExposeVirtualizationExtensions $true
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
Set-VM -VM $vm -CheckpointType Disabled -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
$sys = Add-VMHardDiskDrive -VM $vm -Path (Join-Path $d 'system.vhdx') -Passthru
Add-VMHardDiskDrive -VM $vm -Path (Join-Path $d 'seed.vhdx')
Add-VMHardDiskDrive -VM $vm -Path (Join-Path $d 'state.vhdx')
Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $sys
Set-VMComPort -VM $vm -Number 1 -Path ('\\.\pipe\' + $env:SBX_NAME + '-com1')
Get-VMIntegrationService -VM $vm | Where-Object { $_.Name -eq 'Guest Service Interface' } | Disable-VMIntegrationService
$vm.VMId.Guid`
	out, err := d.PS(ctx, script, map[string]string{"SBX_DIR": dir, "SBX_NAME": spec.Name,
		"SBX_STATE_BYTES": fmt.Sprint(int64(res.DiskGiB) << 30), "SBX_MEM_BYTES": fmt.Sprint(int64(res.MemoryMiB) << 20),
		"SBX_CPUS": fmt.Sprint(res.CPUs)})
	if err != nil {
		return fmt.Errorf("creating the Hyper-V VM: %w", err)
	}
	spec.ID = strings.ToLower(strings.TrimSpace(lastLine(out)))
	if !idRE.MatchString(spec.ID) {
		return fmt.Errorf("Hyper-V did not report the VM's id (%q)", strings.TrimSpace(out))
	}
	b, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, vmConfig), append(b, '\n'), 0o600); err != nil {
		return err
	}
	ok = true
	return nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// Start starts netd, which starts the VM and serves its link, and waits until the guest's sshd
// answers through netd's forward.
func (d *Driver) Start(ctx context.Context) error {
	st, err := d.Status(ctx)
	if err != nil {
		return err
	}
	switch st {
	case driver.NotCreated:
		return driver.ErrNotCreated
	case driver.Broken:
		return errors.New("the sandbox VM's files or its Hyper-V VM are missing (run 'sandbox uninstall', then 'sandbox install')")
	}
	dir := d.dir()
	if running, _ := netd.Running(dir); !running {
		if err := d.Detach(dir); err != nil {
			return fmt.Errorf("starting sandbox netd: %w", err)
		}
	}
	deadline := time.After(bootTimeout)
	for {
		if port, err := netd.SSHPort(dir); err == nil && sshAnswers(port) {
			return nil
		}
		select {
		case <-deadline:
			return fmt.Errorf("the sandbox VM did not answer within %v (its console log: %s; netd's log: %s):\n%s", bootTimeout,
				filepath.Join(dir, console), filepath.Join(dir, netdLog), tail(filepath.Join(dir, netdLog), 10))
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

const bootTimeout = 3 * time.Minute

// Stop shuts the guest down through Hyper-V (its shutdown integration service), turns it off if
// it has not stopped within Grace, and waits for netd, which ends with the VM.
func (d *Driver) Stop(ctx context.Context) error {
	s, err := d.spec()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	env := map[string]string{"SBX_ID": s.ID}
	sctx, cancel := context.WithTimeout(ctx, Grace)
	_, err = d.PS(sctx, prelude+`$v = Get-VM -Id $env:SBX_ID
if ($v.State -ne 'Off') { Stop-VM -VM $v -Force }`, env)
	cancel()
	if err != nil {
		if _, err := d.PS(ctx, prelude+`Stop-VM -VM (Get-VM -Id $env:SBX_ID) -TurnOff -Force`, env); err != nil {
			return fmt.Errorf("stopping the VM: %w", err)
		}
	}
	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) && ctx.Err() == nil {
		if r, err := netd.Running(d.dir()); err == nil && !r {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the VM stopped, but sandbox netd did not end")
}

func (d *Driver) Delete(ctx context.Context) error {
	if s, err := d.spec(); err == nil {
		if err := d.Stop(ctx); err != nil {
			return err
		}
		if _, err := d.PS(ctx, prelude+`Get-VM -Id $env:SBX_ID -ErrorAction SilentlyContinue | Remove-VM -Force`,
			map[string]string{"SBX_ID": s.ID}); err != nil {
			return fmt.Errorf("removing the Hyper-V VM: %w", err)
		}
	}
	if err := os.RemoveAll(d.dir()); err != nil {
		return err
	}
	for _, f := range []string{keyRecord, toolRecord} {
		if err := os.Remove(filepath.Join(d.StateDir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// errNoNetd is the state of a VM whose netd died: the VM has no network until it is restarted.
var errNoNetd = errors.New("sandbox netd is not running, so the sandbox VM has no network; restart it with: sandbox vm start")

func (d *Driver) Endpoint(ctx context.Context) (driver.SSHEndpoint, error) {
	st, err := d.Status(ctx)
	if err != nil {
		return driver.SSHEndpoint{}, err
	}
	switch st {
	case driver.NotCreated:
		return driver.SSHEndpoint{}, driver.ErrNotCreated
	case driver.Running:
	default:
		return driver.SSHEndpoint{}, fmt.Errorf("the sandbox VM is %s", st)
	}
	if !d.Network(ctx).Running {
		return driver.SSHEndpoint{}, errNoNetd
	}
	port, err := netd.SSHPort(d.dir())
	if err != nil {
		return driver.SSHEndpoint{}, fmt.Errorf("netd has not published the VM's SSH port: %w", err)
	}
	key, err := os.ReadFile(filepath.Join(d.StateDir, keyRecord))
	if err != nil {
		return driver.SSHEndpoint{}, fmt.Errorf("the guest's pinned host key is missing: %w", err)
	}
	return driver.SSHEndpoint{Host: "127.0.0.1", Port: port, User: "root", HostKey: strings.TrimSpace(string(key))}, nil
}

// grant gives the VM access to a disk file it did not create (Hyper-V grants it when a disk is
// attached; a replaced file needs it again).
func (d *Driver) grant(ctx context.Context, s vmSpec, path string) error {
	_, err := d.PS(ctx, prelude+`$acl = Get-Acl -Path $env:SBX_PATH
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(('NT VIRTUAL MACHINE\' + $env:SBX_ID), 'FullControl', 'Allow')
$acl.AddAccessRule($rule)
Set-Acl -Path $env:SBX_PATH -AclObject $acl`, map[string]string{"SBX_PATH": path, "SBX_ID": strings.ToUpper(s.ID)})
	return err
}

// ReplaceSystemDisk installs img as the system disk, keeping the current one as prevDisk
// (driver.SystemDiskReplacer). The state disk is not touched.
func (d *Driver) ReplaceSystemDisk(ctx context.Context, img driver.ImageRef) error {
	if st, err := d.Status(ctx); err != nil || st != driver.Stopped {
		return fmt.Errorf("the sandbox VM must be stopped to replace its system disk (it is %v)", st)
	}
	s, err := d.spec()
	if err != nil {
		return err
	}
	if ok, err := isRawGPT(img.Path); err != nil || !ok {
		return fmt.Errorf("%s is not a raw disk image with a GPT partition table", img.Path)
	}
	dir := d.dir()
	next := filepath.Join(dir, nextDisk)
	os.Remove(next)
	if err := d.toVHDX(ctx, next, img.Path, systemDiskGiB<<30); err != nil {
		os.Remove(next)
		return fmt.Errorf("making the system disk from the image: %w", err)
	}
	os.Remove(filepath.Join(dir, prevDisk))
	if err := os.Rename(filepath.Join(dir, systemDisk), filepath.Join(dir, prevDisk)); err != nil {
		os.Remove(next)
		return err
	}
	if err := os.Rename(next, filepath.Join(dir, systemDisk)); err != nil {
		os.Rename(filepath.Join(dir, prevDisk), filepath.Join(dir, systemDisk))
		return err
	}
	return d.grant(ctx, s, filepath.Join(dir, systemDisk))
}

// RollBack makes the previous system disk the system disk again.
func (d *Driver) RollBack(ctx context.Context) error {
	if st, err := d.Status(ctx); err != nil || st != driver.Stopped {
		return fmt.Errorf("the sandbox VM must be stopped to roll back its system disk (it is %v)", st)
	}
	s, err := d.spec()
	if err != nil {
		return err
	}
	dir := d.dir()
	if _, err := os.Stat(filepath.Join(dir, prevDisk)); err != nil {
		return errors.New("no previous system disk is kept")
	}
	if err := os.Remove(filepath.Join(dir, systemDisk)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(filepath.Join(dir, prevDisk), filepath.Join(dir, systemDisk)); err != nil {
		return err
	}
	return d.grant(ctx, s, filepath.Join(dir, systemDisk))
}

// CanRollBack reports whether a previous system disk is kept.
func (d *Driver) CanRollBack(context.Context) bool {
	_, err := os.Stat(filepath.Join(d.dir(), prevDisk))
	return err == nil
}

var _ driver.SystemDiskReplacer = (*Driver)(nil)

// DeclareEndpoints opens a session's declared endpoints in netd (driver.EndpointDeclarer).
func (d *Driver) DeclareEndpoints(_ context.Context, session string, eps []netip.AddrPort, expires time.Time) error {
	return netd.Declare(d.dir(), session, eps, expires, time.Now())
}

// ReleaseEndpoints closes the endpoints of sessions that are no longer live.
func (d *Driver) ReleaseEndpoints(_ context.Context, live func(string) bool) error {
	return netd.Release(d.dir(), live, time.Now())
}

// EndpointSessions is the sessions holding declared endpoints.
func (d *Driver) EndpointSessions(context.Context) ([]string, error) { return netd.Declared(d.dir()) }

var _ driver.EndpointDeclarer = (*Driver)(nil)

// Network reports on netd (driver.NetworkOwner).
func (d *Driver) Network(ctx context.Context) driver.NetworkReport {
	if st, err := d.Status(ctx); err != nil || st != driver.Running {
		return driver.NetworkReport{Detail: "the VM is not running"}
	}
	if r, err := netd.Running(d.dir()); err == nil && r {
		pid, _ := netd.PID(d.dir(), netd.PIDFile)
		return driver.NetworkReport{Running: true, Detail: fmt.Sprintf("running (pid %d)", pid)}
	}
	return driver.NetworkReport{Detail: errNoNetd.Error()}
}

func (d *Driver) HostReach(context.Context) (driver.HostReachControl, error) {
	return driver.HostReachControl{Mechanism: "sandbox netd over a Hyper-V socket (the VM's only network; host addresses refused, declared endpoints allowed)", Scoped: true}, nil
}

func (d *Driver) Probe(ctx context.Context) (driver.Capabilities, error) {
	c := driver.Capabilities{Hypervisor: "hyperv", CPUs: runtime.NumCPU(), DriverBinary: PowerShell, MemoryBytes: sizing.HostMemory()}
	out, err := d.PS(ctx, prelude+`(Get-CimInstance Win32_ComputerSystem).HypervisorPresent
(Get-VMHost).Name | Out-Null
'ok'`, nil)
	switch {
	case err != nil:
		c.Problems = append(c.Problems, "this account cannot use Hyper-V: "+err.Error())
	case !strings.HasPrefix(strings.TrimSpace(out), "True"):
		c.Problems = append(c.Problems, "the Hyper-V hypervisor is not running (turn on Hyper-V and restart)")
	default:
		c.NestedVirt = true // Hyper-V exposes it per VM (ExposeVirtualizationExtensions)
	}
	return c, nil
}

// sshAnswers reports whether an SSH server greets on the forwarded port.
func sshAnswers(port int) bool { return sshGreets("127.0.0.1", port) }

func tail(p string, n int) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
