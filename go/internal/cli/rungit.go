package cli

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"unicode"

	"github.com/samaritanark/agent-sandboxes/go/internal/mounts"
	"github.com/samaritanark/agent-sandboxes/go/internal/sessionspec"
)

// The operator's git name and email in a session (P-17; v2 mounted ~/.gitconfig read-only).
//
// They go in a file of their own that git reads as its system configuration, the lowest layer: the
// image's ~/.gitconfig (git-lfs), a repository's own configuration, and what the agent sets still
// take precedence.
const (
	// GitIdentityEnv is the identity as the host's git gives it: {"name","email","repos":{base
	// name: {"name","email"}}}, the repositories being those with an identity of their own.
	GitIdentityEnv = "SANDBOX_GIT_IDENTITY"
	// GitDir is where in the session's directory the run writes it (sandboxd's daemon.GitDir).
	GitDir = "git"
	// GitConfigDir is that directory in the guest.
	GitConfigDir = "/etc/sandbox-git"
)

type gitIdentity struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

func (g gitIdentity) ok() bool {
	for _, v := range []string{g.Name, g.Email} {
		if len(v) > 256 || strings.ContainsAny(v, "<>") || strings.ContainsFunc(v, unicode.IsControl) {
			return false
		}
	}
	return g != gitIdentity{}
}

// gitQuote is s as a quoted value of a git configuration file.
func gitQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// section is the identity's [user] section ("" when it has neither value).
func (g gitIdentity) section() string {
	s := ""
	if g.Name != "" {
		s += "\tname = " + gitQuote(g.Name) + "\n"
	}
	if g.Email != "" {
		s += "\temail = " + gitQuote(g.Email) + "\n"
	}
	if s == "" {
		return ""
	}
	return "[user]\n" + s
}

// gitIdentityFiles adds the mount and the setting for the operator's git identity to spec, and
// returns the files the run writes and the line it prints (nil and "" when the host gave none).
func (c *cmdCtx) gitIdentityFiles(spec *sessionspec.Spec, s LaunchSpec) (map[string][]byte, string) {
	raw := c.getenv(GitIdentityEnv)
	if raw == "" {
		return nil, ""
	}
	var v struct {
		gitIdentity
		Repos map[string]gitIdentity `json:"repos"`
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		c.warn("the host's git identity is unreadable; git in the session has no name or email: %v", err)
		return nil, ""
	}
	if !v.gitIdentity.ok() {
		v.gitIdentity = gitIdentity{}
	}
	config := "[include]\n\tpath = /etc/gitconfig\n" + v.section()
	files := map[string][]byte{}
	for i, repo := range s.Repos {
		id := v.Repos[path.Base(repo)]
		if !id.ok() {
			continue
		}
		name := fmt.Sprintf("repo-%d", i)
		files[name] = []byte(id.section())
		config += fmt.Sprintf("[includeIf %s]\n\tpath = %s\n", gitQuote("gitdir:"+globEscape(mounts.MountPath(repo, len(s.Repos)))+"/"), GitConfigDir+"/"+name)
	}
	if v.gitIdentity == (gitIdentity{}) && len(files) == 0 {
		return nil, ""
	}
	line := fmt.Sprintf("==> git: commits in the session are made as %s <%s>", v.Name, v.Email)
	if v.gitIdentity == (gitIdentity{}) {
		line = "==> git: no default name and email"
	}
	if len(files) > 0 {
		line += fmt.Sprintf(" (%d of its repositories with an identity of its own)", len(files))
	}
	files["config"] = []byte(config)
	spec.Mounts = append(spec.Mounts, sessionspec.Mount{Kind: sessionspec.AgentConfig,
		Source: sessionspec.SessionStore + "/" + spec.ID + "/" + GitDir, Target: GitConfigDir, ReadOnly: true})
	spec.Env = append(spec.Env, sessionspec.EnvVar{Name: "GIT_CONFIG_SYSTEM", Value: GitConfigDir + "/config"})
	return files, line
}

// globEscape keeps a path literal in a gitdir: pattern.
func globEscape(p string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(p)
}
