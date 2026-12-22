package syncgate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/samaritanark/agent-sandboxes/go/internal/yamllist"
)

// RepoMaskedPaths reads the masked_paths: list from the host checkout's own .sandbox/config.yaml
// (the owner's decision, 2026-11-25: the host reads it itself, with the same reader the policy
// layer uses, because the VM's report of the list could be falsified). The file is read through
// os.Root without following a symlink; a symlinked, non-regular, or oversized file is an error, so
// the caller fails closed. A missing file is an empty list.
func RepoMaskedPaths(repo string) ([]string, error) {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Lstat(yamllist.RepoConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", yamllist.RepoConfig)
	}
	const max = 1 << 20
	if st.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", yamllist.RepoConfig, max)
	}
	f, err := root.Open(yamllist.RepoConfig)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	return yamllist.Extract(b, "masked_paths", false), nil
}

// RepoHooksPath is the host repository's effective core.hooksPath as a slash-separated path
// relative to the repository, or "" when it is unset or outside the repository (then the gate
// has nothing extra to protect: the default .git/hooks is always quarantined). It asks the host's
// git, which reads every config layer the operator's own git commands will (system, global,
// includes, the repository's .git/config, which the VM cannot change). git failing is an error,
// so the caller fails closed.
func RepoHooksPath(repo string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "config", "--get", "--path", "core.hooksPath")
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return "", nil // not set
	}
	if err != nil {
		return "", fmt.Errorf("git config core.hooksPath: %w", err)
	}
	return hooksRel(repo, strings.TrimRight(string(out), "\r\n"))
}

// hooksRel places a hooks path (absolute, or relative to the work tree as git reads it) inside
// repo, comparing real paths so a symlink on either side does not hide it.
func hooksRel(repo, p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(repo, p)
	}
	r, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(r, realPrefix(filepath.Clean(p)))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", nil
	}
	if rel == "." {
		return "", errors.New("core.hooksPath is the repository's own top directory, so any file there could be a hook; refusing to sync")
	}
	return filepath.ToSlash(rel), nil
}

// realPrefix resolves the symlinks of the longest existing prefix of p (a hooks directory need
// not exist yet).
func realPrefix(p string) string {
	rest := ""
	for q := p; ; q = filepath.Dir(q) {
		if r, err := filepath.EvalSymlinks(q); err == nil {
			return filepath.Join(r, rest)
		}
		if q == filepath.Dir(q) {
			return p
		}
		rest = filepath.Join(filepath.Base(q), rest)
	}
}

// execKey matches the git settings whose value git runs, or reads more settings from.
var execKey = regexp.MustCompile(`^(include(if\..*)?\.path|alias\..*|core\.(fsmonitor|pager|editor|sshcommand|askpass|gitproxy|attributesfile|hookspath)|` +
	`sequence\.editor|pager\..*|diff\.(external|.*\.(command|textconv))|filter\..*\.(clean|smudge|process)|merge\..*\.driver|` +
	`(difftool|mergetool|browser|man)\..*\.(cmd|path)|gpg\.(.*\.)?(program|defaultkeycommand)|credential\.(.*\.)?helper|` +
	`interactive\.difffilter|trailer\..*\.(command|cmd)|uploadpack\.packobjectshook|init\.templatedir|hook\..*\.command)$`)

var errNoRepo = errors.New("not a git repository")

// RepoHostExec is the files inside repo, as slash-separated relative paths, that the host's git runs
// or reads settings from although nothing in their names says so: what the hooks link to, the
// configuration files its configuration includes, and the scripts its settings name. The VM must not
// change them unreviewed any more than .git/hooks and .git/config. Like RepoHooksPath it asks the
// host's git, and git failing is an error. What a hook's own text runs is not followed.
func RepoHostExec(repo string) ([]string, error) {
	git := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) && strings.Contains(string(ee.Stderr), "not a git repository") {
			return "", errNoRepo
		}
		if err != nil {
			return "", fmt.Errorf("git %s: %w", args[0], err)
		}
		return string(out), nil
	}
	top, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	add := func(p string) {
		// each step of a chain of links: a change at any of them changes what is read
		for range 40 {
			at := filepath.Join(realPrefix(filepath.Dir(p)), filepath.Base(p)) // the link itself
			if rel, err := filepath.Rel(top, at); err == nil && filepath.IsLocal(rel) && rel != "." {
				found[filepath.ToSlash(rel)] = true
			}
			t, err := os.Readlink(p)
			if err != nil {
				break
			}
			if !filepath.IsAbs(t) {
				t = filepath.Join(realPrefix(filepath.Dir(p)), t)
			}
			p = t
		}
	}
	hooks, err := git("rev-parse", "--git-path", "hooks") // core.hooksPath, or the git directory's own
	if err != nil && err != errNoRepo {
		return nil, err
	} else if err == nil { // (else not a git repository: only the operator's own settings count)
		dir := strings.TrimRight(hooks, "\r\n")
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(repo, dir)
		}
		add(dir)
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if e.Type()&fs.ModeSymlink != 0 {
				add(filepath.Join(dir, e.Name()))
			}
		}
	}
	list, err := git("config", "--list", "--show-origin", "-z")
	if err != nil {
		return nil, err
	}
	home, _ := os.UserHomeDir()
	fields := strings.Split(list, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		origin, isFile := strings.CutPrefix(fields[i], "file:")
		if isFile {
			if !filepath.IsAbs(origin) {
				origin = filepath.Join(repo, origin)
			}
			add(origin)
		}
		key, val, _ := strings.Cut(fields[i+1], "\n")
		if !execKey.MatchString(strings.ToLower(key)) {
			continue
		}
		base, words := repo, append(strings.FieldsFunc(val, func(r rune) bool { return strings.ContainsRune(" \t\n;|&()\"'", r) }), val)
		include := strings.HasPrefix(strings.ToLower(key), "include")
		if include {
			base, words = filepath.Dir(origin), []string{val} // it need not exist yet
		}
		for _, w := range words {
			w = strings.TrimPrefix(w, "!")
			if r, ok := strings.CutPrefix(w, "~/"); ok {
				w = filepath.Join(home, r)
			}
			if w == "" || w[0] == '-' {
				continue
			}
			named := strings.Contains(w, "/") && !strings.ContainsAny(w, " \t\n") // a script that is not there yet
			if !filepath.IsAbs(w) {
				w = filepath.Join(base, w)
			}
			if st, err := os.Lstat(w); include || err == nil && !st.IsDir() || err != nil && named {
				add(w)
			}
		}
	}
	var out []string
	for rel := range found {
		if first, _, _ := strings.Cut(rel, "/"); !strings.EqualFold(first, ".git") { // held already
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out, nil
}
