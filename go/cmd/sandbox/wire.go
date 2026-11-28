package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/app"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/hyperv"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/imagefetch"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/imagesig"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/lima"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/netdvm"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/sizing"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/sshx"
)

// wire picks the VM driver and transport for this host.
func wire(home string) (driver.Driver, app.Transport, error) {
	state := filepath.Join(home, ".sandbox", "vm")
	var d driver.Driver
	switch {
	case hyperv.Recorded(state):
		hd, err := hyperv.Open(state, hyperv.NewRunner(hyperv.PowerShell))
		if err != nil {
			return nil, nil, err
		}
		d = hd
	case netdvm.Recorded(state) != "":
		vd, err := netdvm.Open(state, netdvm.Recorded(state))
		if err != nil {
			return nil, nil, err
		}
		d = vd
	case runtime.GOOS == "darwin" || runtime.GOOS == "linux":
		ld, err := lima.Open(state)
		switch {
		case errors.Is(err, driver.ErrNotCreated):
			d = driver.Absent{}
		case err != nil:
			return nil, nil, err
		default:
			d = ld
		}
	case runtime.GOOS == "windows":
		d = driver.Absent{}
	default:
		d = driver.Absent{Reason: "no VM driver for " + runtime.GOOS}
	}
	ssh, err := sshx.DefaultSSH()
	if err != nil {
		return d, nil, err
	}
	return d, &sshx.Client{SSH: ssh, Identity: filepath.Join(state, "id_ed25519"), KnownHosts: filepath.Join(state, "known_hosts")}, nil
}

// installDeps are install's real host parts: the netd drivers by default (vfkit on macOS, qemu on
// Linux, hyperv on Windows) or Lima, and ssh-keygen for keys.
func installDeps(home string) app.InstallDeps {
	state := filepath.Join(home, ".sandbox", "vm")
	return app.InstallDeps{
		RecordDriver: func(kind, tool string) (driver.Driver, error) {
			if kind == "" {
				kind = map[string]string{"darwin": "vfkit", "linux": "qemu", "windows": "hyperv"}[runtime.GOOS]
			}
			switch kind {
			case "":
				return nil, errors.New("no VM driver for " + runtime.GOOS)
			case "hyperv":
				if runtime.GOOS != "windows" {
					return nil, errors.New("the hyperv driver runs on Windows only")
				}
				ps := hyperv.NewRunner(hyperv.PowerShell)
				if err := hyperv.Record(context.Background(), state, ps); err != nil {
					return nil, err
				}
				return hyperv.Open(state, ps)
			case "vfkit", "qemu":
				if _, err := netdvm.Record(state, kind, tool); err != nil {
					return nil, err
				}
				return netdvm.Open(state, kind)
			case "lima":
			default:
				return nil, errors.New("unknown VM driver '" + kind + "' (vfkit, qemu, hyperv, or lima)")
			}
			if tool == "" {
				tool = "limactl"
			}
			if _, err := lima.Record(state, tool); err != nil {
				return nil, err
			}
			return lima.Open(state)
		},
		GenerateKey: func(comment string) (string, string, error) {
			ssh, err := sshx.DefaultSSH()
			if err != nil {
				return "", "", err
			}
			k, err := sshx.GenerateKey(context.Background(), sshx.DefaultKeygen(ssh), comment)
			return k.Private, k.Public, err
		},
		HostCPUs:   runtime.NumCPU(),
		HostMemGiB: int(sizing.HostMemory() >> 30),
	}
}

// fetchImage is install's and upgrade's release image: ref (default: this binary's own version
// from the release repository), for this machine's architecture, its signature checked against
// the release workflow's identity and Sigstore's pinned trusted root. Only the latest download is
// kept in the cache; the VM keeps its own copy of its disk.
func fetchImage(state string) func(context.Context, string, io.Writer) (string, string, error) {
	return func(ctx context.Context, ref string, out io.Writer) (string, string, error) {
		if ref == "" {
			ref = imagefetch.DefaultRepository + ":" + version
		}
		r, err := imagefetch.ParseRef(ref)
		if err != nil {
			return "", "", err
		}
		trusted, err := imagesig.TrustedRoot()
		if err != nil {
			return "", "", err
		}
		cache := filepath.Join(state, "cache", "images")
		f := &imagefetch.Fetcher{Arch: runtime.GOARCH, Cache: cache,
			Verify: func(_ context.Context, _ imagefetch.Ref, manifestDigest string, bundle []byte) error {
				return imagesig.Verify(trusted, imagesig.Release, bundle, manifestDigest)
			}}
		img, err := f.Fetch(ctx, r, out)
		if err != nil {
			return "", "", err
		}
		if old, _ := filepath.Glob(filepath.Join(cache, "*.raw")); len(old) > 1 {
			for _, p := range old {
				if p != img.Path {
					os.Remove(p)
				}
			}
		}
		return img.Path, img.Version, nil
	}
}
