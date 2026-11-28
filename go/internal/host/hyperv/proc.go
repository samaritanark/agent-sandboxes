package hyperv

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// NewRunner runs scripts with the PowerShell at path: no profile, never interactive, the script
// encoded (-EncodedCommand) so no quoting can change it, and env added to the environment.
func NewRunner(path string) Runner {
	return func(ctx context.Context, script string, env map[string]string) (string, error) {
		cmd := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-EncodedCommand", encode(wrap(script)))
		cmd.Env = os.Environ()
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = strings.TrimSpace(out.String())
			}
			if i := strings.Index(msg, "\n"); i > 0 && len(msg) > 400 {
				msg = msg[:i]
			}
			return out.String(), fmt.Errorf("%v: %s", err, msg)
		}
		return out.String(), nil
	}
}

// wrap makes a failing script print its error as plain text and exit 1: Windows PowerShell
// otherwise serializes errors on a redirected error stream (CLIXML), which no one can read.
func wrap(script string) string {
	return "try {\n" + script + "\n} catch {\n  [Console]::Error.WriteLine($_.Exception.Message)\n  exit 1\n}\n"
}

// sshGreets reports whether an SSH server greets on host:port. Authentication, with the pinned
// host key, is the caller's handshake.
func sshGreets(host string, port int) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 8)
	n, _ := io.ReadFull(c, b)
	return n == 8 && string(b) == "SSH-2.0-"
}

// maxLog bounds netd's and the console's logs; one previous log is kept.
const maxLog = 8 << 20

// openLog opens a log for appending, keeping one previous log once it grows past maxLog.
func openLog(p string) (*os.File, error) {
	if st, err := os.Stat(p); err == nil && st.Size() > maxLog {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
}
