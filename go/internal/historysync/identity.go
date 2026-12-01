package historysync

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"strings"
)

// A repository's history ID names it the same way on every machine (owner decision 2026-11-30),
// so its history meets the one another machine kept for it. The identity it is a hash of depends
// on the operator's choice (history-key: in ~/.sandbox/config.yaml):
//
//   - home (the default): the repository's path below the home directory, "/"-separated, so
//     ~/code/foo is the same repository on macOS, Linux, and Windows; one outside the home is
//     known by its full path, and so only on its own machine;
//   - remote: its origin's URL, without scheme, user, or ".git", so two clones of one repository
//     share their history wherever they are;
//   - path: its full path (history then stays with the machine, though it still outlives the VM).

// HomeIdentity is the identity of a repository at rel, a "/"-separated path below the home.
func HomeIdentity(rel string) string { return "home:" + rel }

// PathIdentity is the identity of a repository known by its full path.
func PathIdentity(abs string) string { return "path:" + abs }

// RemoteIdentity is the identity of a repository with origin URL u, or "" when u is not a URL a
// remote can have.
func RemoteIdentity(u string) string {
	n := NormalizeRemote(u)
	if n == "" {
		return ""
	}
	return "remote:" + n
}

// NormalizeRemote is u as host/path: no scheme, user, or password, the host in lower case, and
// no trailing "/" or ".git". scp-style URLs (git@host:path) are read as ssh ones.
func NormalizeRemote(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || strings.ContainsAny(u, " \t\r\n\x00") {
		return ""
	}
	var host, p string
	if i := strings.Index(u, "://"); i > 0 {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" {
			return "" // file:// and the like: no identity beyond this machine
		}
		host, p = pu.Host, pu.Path
	} else if i := strings.Index(u, ":"); i > 0 && !strings.Contains(u[:i], "/") {
		host, p = u[:i], u[i+1:]
		if j := strings.LastIndex(host, "@"); j >= 0 {
			host = host[j+1:]
		}
	} else {
		return "" // a local path: no identity beyond this machine
	}
	host = strings.ToLower(host)
	p = strings.TrimSuffix(strings.TrimSuffix(path.Clean("/"+p), "/"), ".git")
	if host == "" || p == "" || p == "/" {
		return ""
	}
	return host + p
}

// ID is the history ID of a repository with identity id.
func ID(identity string) string { return hashHex(identity, 8) }

func hashHex(s string, n int) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:n])
}
