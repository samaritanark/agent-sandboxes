// Package syncgate is the host-side gate for VM-origin workspace changes (design 5.6.2, D-24):
// the VM may be controlled by an attacker, so every change it reports is checked here, on the
// host, before anything reaches the operator's checkout. This file classifies paths.
package syncgate

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/samaritanark/agent-sandboxes/go/internal/tables"
)

// Class is what the gate does with a VM-origin change to a path.
type Class int

const (
	Apply      Class = iota // an ordinary file: applied (after the type and link checks)
	Local                   // lock files and in-progress operation state: each side keeps its own (5.6.4 item 1)
	Quarantine              // masked, host-exec, never-VM-to-host, or unknown git state: held for `sandbox sync review`
	Ref                     // refs/heads/*: applied by the ref rules (rule 6)
	PackedRefs              // packed-refs: parsed into ref updates, never copied (rule 6)
	Head                    // HEAD: the HEAD rule (rule 6)
	Index                   // the index: merged by entry (rule 7)
	Object                  // a loose object or pack: hash-verified first (rule 6)
	Attributes              // .gitattributes: checked for driver changes (rule 8)
)

var classNames = map[Class]string{Apply: "apply", Local: "local", Quarantine: "quarantine", Ref: "ref",
	PackedRefs: "packed-refs", Head: "HEAD", Index: "index", Object: "object", Attributes: "attributes"}

func (c Class) String() string { return classNames[c] }

// Host describes the host file system's name matching, which decides what aliases what.
type Host struct {
	CaseInsensitive bool // APFS and NTFS defaults
	NormInsensitive bool // APFS
	Windows         bool // NTFS rules: trailing dots and spaces, 8.3 short names, streams
}

// Repo is the per-repo input the gate needs beyond the built-in tables.
type Repo struct {
	MaskedPaths []string // the repo's masked_paths: entries (a trailing / is a directory)
	HooksPath   string   // the host repo's effective core.hooksPath, relative to the repo, if inside it
	HostExec    []string // files in the repo the host's git runs or reads its configuration from (RepoHostExec)
	ExecVectors []string // the team overlay's additions to the exec-vector list (OverlayExecVectors)
}

// Limits on a VM-origin path.
const (
	MaxPathBytes      = 4096
	MaxComponentBytes = 255
)

// CleanPath validates a VM-origin path: relative, slash-separated, UTF-8, no empty, ".", or ".."
// component, no NUL or other control character, and within the length limits. It returns the
// components. On a Windows host, names NTFS cannot hold or would alias are refused too.
func CleanPath(p string, h Host) ([]string, error) {
	if p == "" || len(p) > MaxPathBytes || !utf8.ValidString(p) {
		return nil, errors.New("invalid path")
	}
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return nil, fmt.Errorf("%q is not a relative slash-separated path", p)
	}
	parts := strings.Split(p, "/")
	for _, c := range parts {
		if c == "" || c == "." || c == ".." || len(c) > MaxComponentBytes {
			return nil, fmt.Errorf("%q has an empty, dot, or oversized component", p)
		}
		for _, r := range c {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%q holds a control character", p)
			}
		}
		if h.Windows {
			if strings.ContainsAny(c, `<>:"|?*`) || strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") {
				return nil, fmt.Errorf("%q cannot be written safely on NTFS", p)
			}
		}
	}
	return parts, nil
}

// asciiSingletons are the characters whose canonical decomposition is a single ASCII character:
// on a normalization-insensitive file system they alias it (KELVIN SIGN is K, so ".git/hooKs"
// spelled with it is ".git/hooks").
var asciiSingletons = map[rune]rune{0x212A: 'K', 0x037E: ';', 0x1FEF: '`'}

// foldRune is the smallest rune in r's simple case-folding orbit.
func foldRune(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < m {
			m = f
		}
	}
	return m
}

// key is the comparison key of one component on this host, used only to decide that a path is
// protected (masked, an exec vector, git state), so it may over-match but must never under-match.
//
// On a case-insensitive host each rune is case-folded: full folding first (sharp s to ss, the fi
// ligature to fi; APFS folds this way, which TestKeyCoversHostAliases found), then simple folding
// (which also takes KELVIN SIGN to k and LONG S to s). On a normalization-insensitive host (APFS) the precomposed and
// decomposed spellings of a name must get the same key, and the standard library has no
// decomposition tables, so the key is coarser: every non-ASCII character is dropped, and so is
// a base character followed by combining marks, with the marks. "café" and "cafe" + U+0301 both
// become "caf". The characters whose canonical decomposition is a single ASCII character
// (KELVIN SIGN, GREEK QUESTION MARK, GREEK VARIA) are mapped first. Over-matching sends a change
// to quarantine, never through. On NTFS, trailing dots and spaces are ignored, as NTFS ignores
// them.
func (h Host) key(c string) string {
	if h.Windows {
		c = strings.TrimRight(c, ". ")
	}
	if !h.CaseInsensitive && !h.NormInsensitive {
		return c
	}
	var in []rune
	for _, r := range c {
		if f, ok := fullFold[r]; ok && h.CaseInsensitive {
			in = append(in, []rune(f)...)
			continue
		}
		in = append(in, r)
	}
	var out []rune
	for _, r := range in {
		if h.NormInsensitive {
			if a, ok := asciiSingletons[r]; ok {
				r = a
			}
		}
		if h.CaseInsensitive {
			r = foldRune(r)
		}
		if h.NormInsensitive {
			if unicode.In(r, unicode.Mn, unicode.Me) {
				if n := len(out); n > 0 && out[n-1] != '/' {
					out = out[:n-1] // the base character the mark composes with
				}
				continue
			}
			if r > 0x7e {
				continue
			}
		}
		out = append(out, r)
	}
	return string(out)
}

// shortName matches an NTFS 8.3 short name such as GIT~1, which can alias any long name.
func shortName(c string) bool {
	base, _, _ := strings.Cut(c, ".")
	i := strings.LastIndexByte(base, '~')
	if i < 1 || i == len(base)-1 || len(base) > 8 {
		return false
	}
	for _, r := range base[i+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Local state under .git that each side keeps (5.6.4 item 1).
var gitLocal = map[string]bool{"MERGE_HEAD": true, "MERGE_MSG": true, "MERGE_MODE": true, "MERGE_AUTOSTASH": true,
	"CHERRY_PICK_HEAD": true, "REVERT_HEAD": true, "BISECT_LOG": true, "AUTO_MERGE": true,
	"rebase-merge": true, "rebase-apply": true, "sequencer": true}

// Never VM to host (rule 6), beyond the exec vectors: quarantined.
var gitNeverIn = map[string]bool{"FETCH_HEAD": true, "ORIG_HEAD": true, "logs": true, "shallow": true}

// Exec vectors at any depth of the work tree (rule 2): a component with one of these names makes
// the path a vector (directories) or the name itself is one (files). Several agents walk up from
// the working directory to the repository root, so depth does not matter.
//
// Agent project config that can run commands on the host (5.6.2 rule 2's "equivalents for the
// other supported agents", researched 2026-11-25):
//   - Claude Code: .claude/ (settings and hooks run commands; skills, commands, and agents carry
//     scripts and commands it runs as they load, and permissions), except what is only instructions
//     (claudeOpen), and .mcp.json (project MCP servers launch programs).
//     code.claude.com/docs/en/claude-directory
//   - .agents/ (skills, read by Codex and others).
//   - Codex CLI: .codex/ (config.toml with hooks and mcp_servers, hooks.json, rules), loaded from
//     every level between the root and the working directory. developers.openai.com/codex/config-advanced
//   - Copilot CLI: .github/hooks/*.json, .github/copilot/settings*.json (inline hooks), .mcp.json
//     and .github/mcp.json (MCP servers); it also reads .claude/settings*.json.
//     docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference
//   - Grok Build: .grok/ (config.toml with mcp_servers and plugins, hooks/*.json); it also reads
//     .cursor/hooks.json, so .cursor/ is held as well. docs.x.ai/build/settings/reference,
//     docs.x.ai/build/features/hooks
//   - opencode: opencode.json, opencode.jsonc, and .opencode/ (plugins/ and tools/ run code).
//     opencode.ai/docs/config
//
// Instruction files (AGENTS.md, CLAUDE.md) run nothing and stay ordinary content.
var execDirs = []string{".vscode", ".idea", ".devcontainer", ".husky", ".githooks", ".mise",
	".codex", ".grok", ".opencode", ".cursor", ".agents", ".gemini", ".windsurf", ".kiro", ".amazonq", ".zed", ".fleet"}
var execFiles = []string{".gitmodules", ".pre-commit-config.yaml", ".overcommit.yml", ".lfsconfig", ".envrc",
	".tool-versions", ".mcp.json", "opencode.json", "opencode.jsonc", ".exrc", ".vimrc", ".nvimrc", ".nvim.lua"}

// execFile is a file name that is an exec vector by its form: lefthook's and mise's configuration
// under every name they read, and a VS Code workspace (settings and tasks).
func (h Host) execFile(key string) bool {
	for _, p := range []string{"lefthook.", "lefthook-local.", ".lefthook"} {
		if strings.HasPrefix(key, h.key(p)) {
			return true
		}
	}
	mise := strings.HasPrefix(key, h.key("mise.")) || strings.HasPrefix(key, h.key(".mise."))
	return mise && strings.HasSuffix(key, h.key(".toml")) || strings.HasSuffix(key, h.key(".code-workspace"))
}

// claudeOpen are the entries of .claude/ that are ordinary content: instructions, and the work
// trees Claude Code makes there (what is below one is classified by its own path).
var claudeOpen = []string{"CLAUDE.md", "rules", "worktrees"}

// execUnderGithub are .github/<name> entries that are exec vectors (Copilot CLI): directories, and
// the one file.
var execUnderGithub = []string{"hooks", "copilot", "mcp.json", "skills", "agents"}

// Classify decides what happens to a VM-origin change at path p in the work tree.
func Classify(p string, h Host, r Repo) (Class, error) {
	parts, err := CleanPath(p, h)
	if err != nil {
		return Quarantine, err
	}
	keys := make([]string, len(parts))
	for i, c := range parts {
		if h.Windows && (shortName(c) || strings.Contains(c, ":")) {
			return Quarantine, nil // could alias anything, .git included
		}
		keys[i] = h.key(c)
	}
	eq := func(i int, name string) bool { return keys[i] == h.key(name) }

	// The repository's own git directory.
	if eq(0, ".git") {
		return classifyGit(parts[1:], keys[1:], h), nil
	}
	// A .git anywhere deeper is a nested repository's (or a submodule's): its config and hooks
	// would run on the host, and none of it is ours to merge.
	for i := 1; i < len(parts); i++ {
		if eq(i, ".git") {
			return Quarantine, nil
		}
	}
	// The repository's own sandbox policy: its config (masked_paths:, vetting settings) and the
	// secret scanner's exception files. A VM-side change to them would loosen the policy the host
	// and the next session apply, so it waits for the operator.
	if eq(0, ".sandbox") || len(parts) == 1 && (eq(0, ".betterleaksignore") || eq(0, ".gitleaksignore")) {
		return Quarantine, nil // also PolicyFiles
	}
	// Rule 1: masked paths, built-in (repo root) and configured.
	if masked(parts, keys, h, r.MaskedPaths) {
		return Quarantine, nil
	}
	// Rule 2: exec vectors.
	for i := range parts {
		for _, d := range execDirs {
			if eq(i, d) {
				return Quarantine, nil
			}
		}
		if eq(i, ".claude") {
			open := false
			for _, n := range claudeOpen {
				// the entry itself (a link in a directory's place) is not content
				open = open || i+1 < len(parts) && eq(i+1, n) && (i+2 < len(parts) || n == "CLAUDE.md")
			}
			if !open {
				return Quarantine, nil
			}
		}
		if eq(i, "mise") && i+1 < len(parts) && (strings.HasPrefix(keys[i+1], h.key("config")) || i > 0 && eq(i-1, ".config")) {
			return Quarantine, nil
		}
	}
	for i := range parts {
		if eq(i, ".github") {
			if i+1 == len(parts) {
				return Quarantine, nil // a link or a file in the directory's place
			}
			for _, n := range execUnderGithub {
				if eq(i+1, n) {
					return Quarantine, nil
				}
			}
		}
	}
	last := len(parts) - 1
	for _, f := range execFiles {
		if eq(last, f) {
			return Quarantine, nil
		}
	}
	if h.execFile(keys[last]) {
		return Quarantine, nil
	}
	// git takes a directory with HEAD, objects, and refs for a repository and runs what its config
	// names (core.fsmonitor), with no .git in the path. Without its HEAD it is none. (At the root
	// .git comes first.)
	if last > 0 && eq(last, "HEAD") {
		return Quarantine, nil
	}
	if overlayExec(keys, h, r.ExecVectors) {
		return Quarantine, nil
	}
	for _, prot := range append([]string{r.HooksPath}, r.HostExec...) {
		if prot == "" {
			continue
		}
		hp := strings.Split(strings.Trim(prot, "/"), "/")
		if len(hp) <= len(parts) {
			match := true
			for i, c := range hp {
				if keys[i] != h.key(c) {
					match = false
					break
				}
			}
			if match {
				return Quarantine, nil
			}
		}
	}
	if eq(last, ".gitattributes") {
		return Attributes, nil
	}
	return Apply, nil
}

func masked(parts, keys []string, h Host, configured []string) bool {
	if len(parts) == 1 {
		for _, m := range tables.MaskedFilePaths {
			if keys[0] == h.key(m) {
				return true
			}
		}
		if strings.HasSuffix(keys[0], h.key(tables.MaskedOpenrcSuffix)) {
			return true
		}
	}
	if keys[0] == h.key(tables.MaskedDirPath) {
		return true
	}
	for _, m := range configured {
		// A mask covers its path and everything below it: a directory mask by definition, and a
		// file mask too, since a VM-side directory at that path would put files there.
		mp := strings.Split(strings.Trim(m, "/"), "/")
		if m == "" || len(mp) > len(parts) {
			continue
		}
		match := true
		for i, c := range mp {
			if keys[i] != h.key(c) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// classifyGit classifies a path under the repository's .git directory (parts excludes ".git").
func classifyGit(parts, keys []string, h Host) Class {
	if len(parts) == 0 {
		return Quarantine // .git itself as a file or link
	}
	k := keys[0]
	is := func(name string) bool { return k == h.key(name) }
	last := parts[len(parts)-1]
	if strings.HasSuffix(h.key(last), h.key(".lock")) {
		return Local
	}
	for name := range gitLocal {
		if is(name) {
			return Local
		}
	}
	switch {
	case len(parts) == 1 && is("HEAD"):
		return Head
	case len(parts) == 1 && is("index"):
		return Index
	case len(parts) == 1 && is("packed-refs"):
		return PackedRefs
	case is("refs") && len(parts) >= 3 && keys[1] == h.key("heads"):
		// The ref rules compare the name by this host's key too: on APFS refs/heads/MAIN is the
		// file refs/heads/main, so protection must not hang on the spelling.
		if !h.CaseInsensitive && !h.NormInsensitive || exactASCII(parts) {
			return Ref
		}
		return Quarantine // a branch name that only aliases on this host
	case is("objects"):
		if len(parts) >= 2 && keys[1] == h.key("info") {
			return Quarantine // alternates (rule 2)
		}
		if len(parts) == 3 && isHex(parts[1], 2) && isHex(parts[2], len(parts[2])) && (len(parts[2]) == 38 || len(parts[2]) == 62) {
			return Object
		}
		if len(parts) == 3 && parts[1] == "pack" && (strings.HasSuffix(parts[2], ".pack") || strings.HasSuffix(parts[2], ".idx")) &&
			strings.HasPrefix(parts[2], "pack-") {
			return Object
		}
		return Quarantine
	}
	for name := range gitNeverIn {
		if is(name) {
			return Quarantine
		}
	}
	// config, hooks/, info/, modules/, worktrees/, config.worktree, refs other than heads, and
	// anything not named above.
	return Quarantine
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func exactASCII(parts []string) bool {
	for _, p := range parts {
		for _, r := range p {
			if r > 0x7e {
				return false
			}
		}
	}
	return true
}

// PolicyFiles are the entries at a repository's root that the launch's gates read their settings
// and exceptions from, in the VM's copy.
var PolicyFiles = []string{".sandbox", ".betterleaksignore", ".gitleaksignore"}

// IsPolicy is a path at or below one of PolicyFiles.
func IsPolicy(p string, h Host) bool {
	first, _, _ := strings.Cut(p, "/")
	for _, f := range PolicyFiles {
		if h.key(first) == h.key(f) {
			return true
		}
	}
	return false
}

// IsMasked reports whether p is a masked path (rule 1: never crosses in either direction), as
// opposed to the other protected classes, which flow host to VM.
func IsMasked(p string, h Host, r Repo) bool {
	parts, err := CleanPath(p, h)
	if err != nil {
		return false
	}
	keys := make([]string, len(parts))
	for i, c := range parts {
		keys[i] = h.key(c)
	}
	return masked(parts, keys, h, r.MaskedPaths)
}
