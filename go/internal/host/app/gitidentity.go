package app

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

// GitIdentityEnv is the launch's git identity (cli.GitIdentityEnv).
const GitIdentityEnv = "SANDBOX_GIT_IDENTITY"

// gitIdentity is a git user name and email.
type gitIdentity struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// gitIdentityIn is the identity the operator's git would commit with in dir, a repository, or
// outside any ("" for dir). It asks the host's git, so that conditional includes (another identity
// for some remotes or directories) are followed as they are for the operator. A value that is
// empty, very long, or has a control character or angle bracket counts as not set.
func (a *app) gitIdentityIn(dir string) gitIdentity {
	get := func(key string) string {
		cmd := exec.CommandContext(a.ctx, "git", "config", "--get", key)
		cmd.Dir = dir
		if dir == "" {
			cmd = exec.CommandContext(a.ctx, "git", "config", "--global", "--includes", "--get", key)
			cmd.Dir = os.TempDir()
		}
		out, err := cmd.Output()
		v := strings.TrimSpace(string(out))
		if err != nil || len(v) > 256 || strings.ContainsAny(v, "<>") || strings.ContainsFunc(v, unicode.IsControl) {
			return ""
		}
		return v
	}
	return gitIdentity{Name: get("user.name"), Email: get("user.email")}
}

// gitIdentityEnv is the launch setting that gives a session the operator's git name and email, and
// nothing else of their git configuration (v2 mounted ~/.gitconfig whole). A repository whose
// identity is not the default one is listed by its base name, which is its directory in the
// session. Nothing is returned when git has no identity.
func (a *app) gitIdentityEnv(repos []string) []string {
	v := struct {
		gitIdentity
		Repos map[string]gitIdentity `json:"repos,omitempty"`
	}{gitIdentity: a.gitIdentityIn(""), Repos: map[string]gitIdentity{}}
	for _, r := range repos {
		if id := a.gitIdentityIn(r); id != v.gitIdentity && id != (gitIdentity{}) {
			v.Repos[filepath.Base(r)] = id
		}
	}
	if v.gitIdentity == (gitIdentity{}) && len(v.Repos) == 0 {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return []string{GitIdentityEnv + "=" + string(b)}
}
