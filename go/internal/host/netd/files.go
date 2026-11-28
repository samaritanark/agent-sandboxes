package netd

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The supervisor's files in its state directory.
const (
	LockFile      = "netd.lock" // held (flock) by the supervisor and the hypervisor while the VM lives
	PIDFile       = "netd.pid"
	VMPIDFile     = "vm.pid" // the hypervisor's process id
	SSHPortFile   = "ssh.port"
	EndpointsName = "endpoints" // declared host endpoints, one ip:port per line
)

// SSHPort is the host loopback port forwarded to the guest's sshd.
func SSHPort(dir string) (int, error) {
	b, err := os.ReadFile(filepath.Join(dir, SSHPortFile))
	if err != nil {
		return 0, err
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf("bad %s", SSHPortFile)
	}
	return p, nil
}

// PID is the process id recorded in dir's file name (PIDFile or VMPIDFile). A recorded id may
// since have been reused: check the process before signalling it.
func PID(dir, name string) (int, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, err
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || p <= 1 {
		return 0, fmt.Errorf("bad %s", name)
	}
	return p, nil
}

func writeFile(dir, name, content string) error {
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}
