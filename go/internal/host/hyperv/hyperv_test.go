package hyperv

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
)

// fakePS is Hyper-V: it records each script and its environment, and acts on the ones that make
// files (as Convert-VHD would).
type fakePS struct {
	calls   []call
	state   string // Get-VM's state ("missing" when there is no VM)
	id      string // New-VM's VMId
	fail    string // a script holding this fails
	failErr error
}

type call struct {
	script string
	env    map[string]string
}

func (f *fakePS) run(_ context.Context, script string, env map[string]string) (string, error) {
	f.calls = append(f.calls, call{script, env})
	if f.fail != "" && strings.Contains(script, f.fail) {
		return "", f.failErr
	}
	switch {
	case strings.Contains(script, "Convert-VHD"):
		b, err := os.ReadFile(env["SBX_SRC"])
		if err != nil || len(b) < 512 || string(b[len(b)-512:len(b)-504]) != "conectix" {
			return "", errors.New("not a VHD")
		}
		return "", os.WriteFile(env["SBX_DST"], []byte("vhdx"), 0o600)
	case strings.Contains(script, "New-VM"):
		return "\n" + f.id + "\r\n", nil
	case strings.Contains(script, "$v.State.ToString()"):
		return f.state + "\r\n", nil
	}
	return "", nil
}

func (f *fakePS) find(sub string) []call {
	var out []call
	for _, c := range f.calls {
		if strings.Contains(c.script, sub) {
			out = append(out, c)
		}
	}
	return out
}

func rawImage(t *testing.T, dir string) string {
	p := filepath.Join(dir, "image.raw")
	b := make([]byte, 4096)
	copy(b[512:], "EFI PART")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var seed = driver.SeedConfig{Hostname: "sandbox", AuthorizedKey: "ssh-ed25519 AAAAclient c", HostKeyPrivate: "-----PRIVATE-----", HostKeyPublic: "ssh-ed25519 AAAAhost h"}

func newDriver(t *testing.T) (*Driver, *fakePS) {
	f := &fakePS{state: "Off", id: "0A1B2C3D-0000-4000-8000-00000000ABCD"}
	return &Driver{StateDir: t.TempDir(), PS: f.run, Detach: func(string) error { return errors.New("no netd in tests") }}, f
}

// TestCreate: the seed and system disks are made as fixed VHDs and converted, the VM is created
// with no network adapter, nested virtualization, static memory, and no checkpoints or Guest
// Service Interface, and vm.json, written last, records it. Every value reaches a script through
// its environment.
func TestCreate(t *testing.T) {
	d, f := newDriver(t)
	img := rawImage(t, t.TempDir())
	if st, _ := d.Status(context.Background()); st != driver.NotCreated {
		t.Fatalf("before: %v", st)
	}
	if err := d.Create(context.Background(), driver.ImageRef{Path: img}, driver.Resources{CPUs: 4, MemoryMiB: 8192, DiskGiB: 20}, seed); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(d.StateDir, Kind)
	var s vmSpec
	b, _ := os.ReadFile(filepath.Join(dir, vmConfig))
	if err := json.Unmarshal(b, &s); err != nil || s.ID != "0a1b2c3d-0000-4000-8000-00000000abcd" || !nameRE.MatchString(s.Name) || s.CPUs != 4 || s.MemoryMiB != 8192 {
		t.Errorf("vm.json: %s", b)
	}
	if k, _ := os.ReadFile(filepath.Join(d.StateDir, keyRecord)); string(k) != seed.HostKeyPublic+"\n" {
		t.Errorf("pinned key %q", k)
	}
	conv := f.find("Convert-VHD")
	if len(conv) != 2 || conv[0].env["SBX_DST"] != filepath.Join(dir, seedDisk) || conv[1].env["SBX_DST"] != filepath.Join(dir, systemDisk) ||
		conv[1].env["SBX_SIZE"] != "8589934592" {
		t.Errorf("conversions: %+v", conv)
	}
	for _, p := range []string{seedDisk + ".vhd", systemDisk + ".vhd"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
			t.Errorf("%s was left behind", p)
		}
	}
	nv := f.find("New-VM")
	if len(nv) != 1 {
		t.Fatalf("New-VM: %d", len(nv))
	}
	sc, env := nv[0].script, nv[0].env
	for _, want := range []string{"Remove-VMNetworkAdapter", "-ExposeVirtualizationExtensions $true", "-DynamicMemoryEnabled $false",
		"-CheckpointType Disabled", "-EnableSecureBoot Off", "'Guest Service Interface' } | Disable-VMIntegrationService", "-Generation 2"} {
		if !strings.Contains(sc, want) {
			t.Errorf("the VM script lacks %q", want)
		}
	}
	if env["SBX_CPUS"] != "4" || env["SBX_MEM_BYTES"] != "8589934592" || env["SBX_STATE_BYTES"] != "21474836480" || env["SBX_DIR"] != dir || env["SBX_NAME"] != s.Name {
		t.Errorf("env %v", env)
	}
	for _, c := range f.calls {
		if strings.Contains(c.script, d.StateDir) || strings.Contains(c.script, s.Name) || !strings.HasPrefix(c.script, prelude) {
			t.Errorf("a value in a script's text, or no prelude:\n%s", c.script)
		}
	}
	if err := d.Create(context.Background(), driver.ImageRef{Path: img}, driver.Resources{CPUs: 4, MemoryMiB: 8192, DiskGiB: 20}, seed); err == nil {
		t.Error("a second create")
	}
}

// TestCreateFails: a failed create removes the VM and its directory; bad inputs touch nothing.
func TestCreateFails(t *testing.T) {
	d, f := newDriver(t)
	f.fail, f.failErr = "New-VM", errors.New("access denied")
	img := rawImage(t, t.TempDir())
	res := driver.Resources{CPUs: 4, MemoryMiB: 8192, DiskGiB: 20}
	if err := d.Create(context.Background(), driver.ImageRef{Path: img}, res, seed); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(d.StateDir, Kind)); err == nil {
		t.Error("the directory of a failed create was kept")
	}
	if len(f.find("| Remove-VM -Force")) != 1 {
		t.Error("the half-made VM was not removed")
	}
	d, f = newDriver(t)
	f.id = "not an id"
	if err := d.Create(context.Background(), driver.ImageRef{Path: img}, res, seed); err == nil {
		t.Error("an unreadable VM id was accepted")
	}
	d, f = newDriver(t)
	notGPT := filepath.Join(t.TempDir(), "x.raw")
	os.WriteFile(notGPT, make([]byte, 4096), 0o600)
	for name, c := range map[string]struct {
		img string
		res driver.Resources
	}{"relative": {"image.raw", res}, "not GPT": {notGPT, res}, "no CPUs": {img, driver.Resources{MemoryMiB: 8192, DiskGiB: 20}}} {
		if err := d.Create(context.Background(), driver.ImageRef{Path: c.img}, c.res, seed); err == nil {
			t.Errorf("%s: created", name)
		}
	}
	if len(f.find("New-VM")) != 0 {
		t.Error("a bad create reached Hyper-V")
	}
}

func created(t *testing.T) (*Driver, *fakePS) {
	d, f := newDriver(t)
	if err := d.Create(context.Background(), driver.ImageRef{Path: rawImage(t, t.TempDir())}, driver.Resources{CPUs: 2, MemoryMiB: 4096, DiskGiB: 10}, seed); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	return d, f
}

// TestStatus: Hyper-V's states, a missing VM, and a damaged vm.json.
func TestStatus(t *testing.T) {
	d, f := created(t)
	for state, want := range map[string]driver.State{"Off": driver.Stopped, "Saved": driver.Stopped, "Paused": driver.Stopped,
		"Running": driver.Running, "Starting": driver.Running, "missing": driver.Broken} {
		f.state = state
		if st, _ := d.Status(context.Background()); st != want {
			t.Errorf("%s: %v", state, st)
		}
	}
	if c := f.calls[0]; c.env["SBX_ID"] != "0a1b2c3d-0000-4000-8000-00000000abcd" {
		t.Errorf("env %v", c.env)
	}
	f.fail, f.failErr = "Get-VM", errors.New("no Hyper-V")
	if st, err := d.Status(context.Background()); st != driver.Broken || err == nil {
		t.Errorf("Hyper-V unreachable: %v %v", st, err)
	}
	f.fail, f.state = "", "Running" // so only the damage can make it broken
	for _, bad := range []string{`{"name":"x; Remove-Item C:\\","id":"0a1b2c3d-0000-4000-8000-00000000abcd","cpus":1,"memoryMiB":512}`,
		`{"name":"sandbox-0123456789ab","id":"y","cpus":1,"memoryMiB":512}`} {
		os.WriteFile(filepath.Join(d.StateDir, Kind, vmConfig), []byte(bad), 0o600)
		if st, _ := d.Status(context.Background()); st != driver.Broken {
			t.Errorf("a damaged vm.json (%s): %v", bad, st)
		}
	}
}

// TestReplaceAndRollBack: a stopped VM's system disk is replaced and kept for a roll-back; the VM
// is granted the file each time; a running VM refuses.
func TestReplaceAndRollBack(t *testing.T) {
	d, f := created(t)
	dir := filepath.Join(d.StateDir, Kind)
	f.state = "Running"
	if err := d.ReplaceSystemDisk(context.Background(), driver.ImageRef{Path: rawImage(t, t.TempDir())}); err == nil {
		t.Error("replaced a running VM's disk")
	}
	f.state = "Off"
	os.WriteFile(filepath.Join(dir, systemDisk), []byte("old"), 0o600)
	if d.CanRollBack(context.Background()) {
		t.Error("a roll-back before any upgrade")
	}
	if err := d.ReplaceSystemDisk(context.Background(), driver.ImageRef{Path: rawImage(t, t.TempDir())}); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(filepath.Join(dir, systemDisk))
	prev, _ := os.ReadFile(filepath.Join(dir, prevDisk))
	if string(cur) != "vhdx" || string(prev) != "old" || !d.CanRollBack(context.Background()) {
		t.Errorf("after replace: %q %q", cur, prev)
	}
	g := f.find("Set-Acl")
	if len(g) != 1 || g[0].env["SBX_PATH"] != filepath.Join(dir, systemDisk) || g[0].env["SBX_ID"] != "0A1B2C3D-0000-4000-8000-00000000ABCD" {
		t.Errorf("grant: %+v", g)
	}
	if err := d.RollBack(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur, _ = os.ReadFile(filepath.Join(dir, systemDisk))
	if string(cur) != "old" || d.CanRollBack(context.Background()) || len(f.find("Set-Acl")) != 2 {
		t.Errorf("after roll-back: %q", cur)
	}
	if err := d.RollBack(context.Background()); err == nil {
		t.Error("a second roll-back")
	}
}

// TestStop: a guest that does not shut down is turned off; a VM never created stops at once.
func TestStop(t *testing.T) {
	d, f := created(t)
	f.fail, f.failErr = "Stop-VM -VM $v -Force", errors.New("the guest did not answer")
	if err := d.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.find("-TurnOff")) != 1 {
		t.Error("not turned off")
	}
	d, f = newDriver(t)
	if err := d.Stop(context.Background()); err != nil || len(f.calls) != 0 {
		t.Errorf("no VM: %v %d", err, len(f.calls))
	}
}

// TestDelete: the VM is removed from Hyper-V, then its files and records.
func TestDelete(t *testing.T) {
	d, f := created(t)
	if err := d.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.find("| Remove-VM -Force")) != 1 {
		t.Error("the VM was not removed")
	}
	for _, p := range []string{Kind, keyRecord} {
		if _, err := os.Stat(filepath.Join(d.StateDir, p)); err == nil {
			t.Errorf("%s kept", p)
		}
	}
}

// TestEndpoint: a running VM without netd has no network; a stopped one has no endpoint.
func TestEndpoint(t *testing.T) {
	d, f := created(t)
	if _, err := d.Endpoint(context.Background()); err == nil {
		t.Error("an endpoint of a stopped VM")
	}
	f.state = "Running"
	if _, err := d.Endpoint(context.Background()); !errors.Is(err, errNoNetd) {
		t.Errorf("without netd: %v", err)
	}
	if err := d.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "netd") {
		t.Errorf("start without netd: %v", err)
	}
}

// TestEncode: -EncodedCommand's UTF-16LE base64, which keeps any character in a script as written.
func TestEncode(t *testing.T) {
	s := "Write-Output 'é \"q\" $env:X'"
	b, _ := base64.StdEncoding.DecodeString(encode(s))
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	if string(utf16.Decode(u)) != s {
		t.Errorf("round trip: %q", string(utf16.Decode(u)))
	}
}

// TestRecord: Hyper-V must answer for this account, the link's socket service is registered under
// its id (passed in the environment), and only then is the driver recorded.
func TestRecord(t *testing.T) {
	dir := t.TempDir()
	if Recorded(dir) {
		t.Error("recorded before install")
	}
	f := &fakePS{fail: "Get-VMHost", failErr: errors.New("access denied")}
	if err := Record(context.Background(), dir, f.run); err == nil || !strings.Contains(err.Error(), "Hyper-V Administrators") || Recorded(dir) {
		t.Errorf("no Hyper-V access: %v", err)
	}
	f = &fakePS{fail: "GuestCommunicationServices", failErr: errors.New("requested registry access is not allowed")}
	if err := Record(context.Background(), dir, f.run); err == nil || !strings.Contains(err.Error(), "administrator terminal") || Recorded(dir) {
		t.Errorf("not an administrator: %v", err)
	}
	f = &fakePS{}
	if err := Record(context.Background(), dir, f.run); err != nil || !Recorded(dir) {
		t.Fatalf("%v", err)
	}
	reg := f.find("GuestCommunicationServices")
	if len(reg) != 1 || reg[0].env["SBX_SERVICE"] != "73627831-facb-11e6-bd58-64006a7986d3" || !strings.Contains(reg[0].script, "ElementName") {
		t.Errorf("registration: %+v", reg)
	}
	if _, err := Open(dir, f.run); err != nil {
		t.Errorf("open: %v", err)
	}
	if _, err := Open(t.TempDir(), f.run); !errors.Is(err, driver.ErrNotCreated) {
		t.Errorf("open before install: %v", err)
	}
}

// TestWrap: a failing script prints its message as text and exits 1.
func TestWrap(t *testing.T) {
	w := wrap("Get-Thing")
	if !strings.HasPrefix(w, "try {\nGet-Thing\n}") || !strings.Contains(w, "[Console]::Error.WriteLine($_.Exception.Message)") || !strings.Contains(w, "exit 1") {
		t.Errorf("%s", w)
	}
}

// TestDiskNames: every disk Hyper-V's tools make or read ends in .vhdx.
func TestDiskNames(t *testing.T) {
	for _, n := range []string{systemDisk, prevDisk, nextDisk, stateDisk, seedDisk} {
		if filepath.Ext(n) != ".vhdx" {
			t.Errorf("%s", n)
		}
	}
}
