// Package mounts holds the workspace mount rules of a Tier 2/3 session: which paths in each repo
// are masked (an empty file over a sensitive file, an empty directory over a directory) and which
// host-exec vectors are mounted read-only. It is the decision half of v2's pod-manifest volume
// builders (lib/manifest.sh build_volume_mounts_block, _readonly_workspace_entries) and the tables
// in lib/filesystem.sh; in v3 the session spec carries the result to sandboxd (design 5.4.2), and
// the host-side sync gate shares the tables (5.4.1). Rendering Kubernetes volumes is not ported.
package mounts

import (
	"os"
	"sort"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/bashcompat"
	"github.com/samaritanark/agent-sandboxes/go/internal/config"
	"github.com/samaritanark/agent-sandboxes/go/internal/gate"
	"github.com/samaritanark/agent-sandboxes/go/internal/gitindex"
)

// ReadonlyPath is one READONLY_WORKSPACE_PATHS entry: a workspace-relative path and whether it is
// a directory.
type ReadonlyPath struct {
	Rel string
	Dir bool
}

// ReadonlyPaths is READONLY_WORKSPACE_PATHS (lib/filesystem.sh): git's config and hooks,
// submodules, and editor and devcontainer config, which the operator's own tools would execute.
var ReadonlyPaths = []ReadonlyPath{{".git/config", false}, {".git/hooks", true}, {".gitmodules", false},
	{".vscode", true}, {".idea", true}, {".devcontainer", true}}

// Kind is what a mount does.
type Kind int

const (
	MaskFile     Kind = iota // an empty file over a sensitive file
	MaskDir                  // an empty directory over a sensitive directory
	ReadonlyFile             // the real file, read-only
	ReadonlyDir              // the real directory, read-only
)

// Mount is one overlay in one repo. Index is the entry's position in its list: the line of a
// configured masked_paths entry (MaskDir from masked_paths), or the READONLY_WORKSPACE_PATHS index
// of a read-only one (len(ReadonlyPaths) for a .git pointer file); -1 otherwise.
type Mount struct {
	Repo  int
	Rel   string
	Kind  Kind
	Index int
	Kube  bool // the .kube directory mask (MaskedDirPath)
}

func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }
func isDir(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }

// openrcFiles is `find REPO -maxdepth 1 -name '*-openrc.sh' -type f | sort`: regular files (not
// links) directly in the repo, by name.
func openrcFiles(repo string) []string {
	ents, err := os.ReadDir(repo)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && bashcompat.Glob(gate.MaskedOpenrcPattern, e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// Masks is one repo's masks, in v2's mount order: the fixed sensitive files that exist ([[ -f ]],
// which follows a link), the *-openrc.sh files, the repo's configured masked_paths (a trailing
// slash is a directory; each entry only when it exists as that type), then .kube when it is a
// directory.
func Masks(i int, repo string) []Mount {
	var out []Mount
	for _, p := range gate.MaskedFilePaths {
		if isFile(repo + "/" + p) {
			out = append(out, Mount{Repo: i, Rel: p, Kind: MaskFile, Index: -1})
		}
	}
	for _, f := range openrcFiles(repo) {
		out = append(out, Mount{Repo: i, Rel: f, Kind: MaskFile, Index: -1})
	}
	for idx, mp := range config.LoadRepoMaskedPaths(repo) {
		switch {
		case mp == "":
		case strings.HasSuffix(mp, "/"):
			if isDir(repo + "/" + strings.TrimSuffix(mp, "/")) {
				out = append(out, Mount{Repo: i, Rel: strings.TrimSuffix(mp, "/"), Kind: MaskDir, Index: idx})
			}
		default:
			if isFile(repo + "/" + mp) {
				out = append(out, Mount{Repo: i, Rel: mp, Kind: MaskFile, Index: -1})
			}
		}
	}
	if isDir(repo + "/" + gate.MaskedDirPath) {
		out = append(out, Mount{Repo: i, Rel: gate.MaskedDirPath, Kind: MaskDir, Index: -1, Kube: true})
	}
	return out
}

// DropCommitted is ms without the masks over what git tracks unchanged in repo (a file, or a
// directory holding only such files): their content is in the repository's objects, so a mask
// hides nothing and only makes git report them changed or deleted (deviation.CommittedMasks).
func DropCommitted(ms []Mount, repo string) []Mount {
	clean := gitindex.OpenClean(repo)
	defer clean.Close()
	var out []Mount
	for _, m := range ms {
		if (m.Kind == MaskFile && clean.File(m.Rel)) || (m.Kind == MaskDir && clean.Dir(m.Rel)) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Readonly is _readonly_workspace_entries: each READONLY_WORKSPACE_PATHS entry that exists as its
// kind (following a link), then .git when it is a regular file (a linked worktree's or a
// submodule's pointer, which the agent must not repoint).
func Readonly(i int, repo string) []Mount {
	var out []Mount
	for idx, p := range ReadonlyPaths {
		full := repo + "/" + p.Rel
		switch {
		case !p.Dir && isFile(full):
			out = append(out, Mount{Repo: i, Rel: p.Rel, Kind: ReadonlyFile, Index: idx})
		case p.Dir && isDir(full):
			out = append(out, Mount{Repo: i, Rel: p.Rel, Kind: ReadonlyDir, Index: idx})
		}
	}
	if isFile(repo + "/.git") {
		out = append(out, Mount{Repo: i, Rel: ".git", Kind: ReadonlyFile, Index: len(ReadonlyPaths)})
	}
	return out
}

// MountPath is _workspace_mount_path: /workspace for one repo, /workspace/<basename> for several.
func MountPath(repo string, total int) string {
	if total == 1 {
		return "/workspace"
	}
	return "/workspace/" + bashcompat.Basename(repo)
}

// Mismatch is a path a mask would cover that exists as a type the mask cannot cover: Expected is
// "file" or "directory", Actual what _path_type printed ("symlink", "directory", "file", "other").
type Mismatch struct {
	Path, Expected, Actual string
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// pathType is _path_type: a symlink first (whatever it points to), then what stat sees.
func pathType(p string) string {
	if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "symlink"
	}
	switch {
	case isDir(p):
		return "directory"
	case isFile(p):
		return "file"
	}
	return "other"
}

// Mismatches is the type check of _classify_one_repo_for_masking (lib/filesystem.sh), which
// check_masking_paths turns into a refused launch. v2 needed it because gVisor crashed on a mount
// of the wrong type; v3 keeps it as policy (the owner's decision, 2026-11-25), since a mask of the
// wrong type covers nothing. Its other half, root-owned leftover mountpoints from a kubelet, has no
// v3 counterpart and is not ported.
//
// Order follows the bash: the fixed sensitive files, .kube, the *-openrc.sh names, then the
// configured masked_paths. The openrc names come from `find REPO -maxdepth 1 -name PATTERN`, which
// tests the repo itself first and then every entry of any type, a dangling link included; find
// lists entries in directory order, and the port sorts them by name (the same order whenever at
// most one of them mismatches).
func Mismatches(repo string) []Mismatch {
	var out []Mismatch
	check := func(full, want string) {
		ok := isFile(full)
		if want == "directory" {
			ok = isDir(full)
		}
		if !ok {
			out = append(out, Mismatch{full, want, pathType(full)})
		}
	}
	for _, p := range gate.MaskedFilePaths {
		if full := repo + "/" + p; exists(full) {
			check(full, "file")
		}
	}
	if full := repo + "/" + gate.MaskedDirPath; exists(full) {
		check(full, "directory")
	}
	if bashcompat.Glob(gate.MaskedOpenrcPattern, bashcompat.Basename(repo)) && exists(repo) {
		check(repo, "file")
	}
	if ents, err := os.ReadDir(repo); err == nil {
		sep := "/"
		if strings.HasSuffix(repo, "/") {
			sep = "" // find joins "dir/" and "x" as "dir/x"
		}
		for _, e := range ents {
			if bashcompat.Glob(gate.MaskedOpenrcPattern, e.Name()) {
				check(repo+sep+e.Name(), "file")
			}
		}
	}
	for _, rel := range config.LoadRepoMaskedPaths(repo) {
		if rel == "" {
			continue
		}
		want, bare := "file", rel
		if strings.HasSuffix(rel, "/") {
			want, bare = "directory", strings.TrimSuffix(rel, "/")
		}
		if full := repo + "/" + bare; exists(full) {
			check(full, want)
		}
	}
	return out
}
