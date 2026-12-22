package app

// `sandbox mask add` and `sandbox exceptions add|migrate` change a repository's policy files. The
// policy layer runs in the VM, so they change the VM's copy; the sync holds that change for review as
// it would an agent's, and a launch puts the host's version back (Engine.RestorePolicy). Here the
// host carries the operator's own change to their checkout: it syncs first, so the copy starts from
// the host's files, runs the command, and then shows what changed and asks. It asks, rather than
// applying it, because a session running on the same repository can write those files too.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/samaritanark/agent-sandboxes/go/internal/host/driver"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncengine"
	"github.com/samaritanark/agent-sandboxes/go/internal/host/syncgate"
)

// policyEdit is the repository whose policy files the command args changes, or "" for any other
// command, and for one the VM is to refuse or answer itself (no such repository, --help).
func (a *app) policyEdit(args []string) string {
	if len(args) < 2 {
		return ""
	}
	switch args[0] + " " + args[1] {
	case "mask add", "exceptions add", "exceptions migrate":
	default:
		return ""
	}
	repo := ""
	for i := 2; i < len(args); i++ {
		switch v := args[i]; {
		case v == "-h" || v == "--help":
			return ""
		case v == "--repo" && i+1 < len(args):
			i++
			repo = args[i]
		case strings.HasPrefix(v, "--repo="):
			repo = v[len("--repo="):]
		}
	}
	repo = a.expandTilde(repo)
	if !filepath.IsAbs(repo) {
		return ""
	}
	repo = filepath.Clean(repo)
	if st, err := os.Lstat(filepath.Join(repo, ".git")); err != nil || !st.IsDir() {
		return ""
	}
	return repo
}

// editPolicy runs args, a command that changes repo's policy files, and offers its change to the
// host's checkout.
func (a *app) editPolicy(ep driver.SSHEndpoint, repo string, args []string) int {
	a.syncAndMirror(ep, []string{repo})
	store := &syncgate.Store{Dir: filepath.Join(a.env.StateDir, "quarantine")}
	before := map[string]bool{} // what was already held is not this command's change
	for _, h := range a.held(store) {
		before[h.ID] = true
	}
	rc, err := a.env.Transport.Run(a.ctx, ep, a.vmArgvEnv(nil, args...), a.env.Stdin, a.env.Stdout, a.env.Stderr, a.env.StdinTTY)
	if err != nil {
		a.die("cannot run the command in the sandbox VM: %v", err)
	}
	// even after a failure: it may have changed something first
	if _, _, err := a.syncRepo(ep, repo); err != nil {
		a.die("the change was made in the VM's copy only; %v", err)
	}
	applied := false
	host := syncgate.ProbeHost(repo)
	for _, h := range a.held(store) {
		if h.Repo == repo && !before[h.ID] && syncgate.IsPolicy(h.Path, host) && a.offerHeld(store, h.ID) {
			applied = true
		}
	}
	if applied {
		if _, _, err := a.syncRepo(ep, repo); err != nil { // so the VM's copy has it too
			a.die("%v", err)
		}
	}
	return rc
}

func (a *app) held(store *syncgate.Store) []syncgate.Held {
	held, err := store.List()
	if err != nil {
		a.die("cannot read the quarantine: %v", err)
	}
	return held
}

// offerHeld shows held change id and applies it to the checkout if the operator agrees; otherwise it
// stays held, and the operator is told how to apply it.
func (a *app) offerHeld(store *syncgate.Store, id string) bool {
	h, c, err := store.Get(id)
	if err != nil {
		a.die("%v", err)
	}
	out := a.env.Stdout
	fmt.Fprintf(out, "\nThis changes %s in your checkout of %s (%s):\n", h.Path, h.Repo, h.Op)
	switch c.Op {
	case syncgate.OpWrite:
		cur, _ := os.ReadFile(filepath.Join(h.Repo, filepath.FromSlash(h.Path)))
		for _, l := range strings.Split(strings.TrimSuffix(visible(syncgate.LineDiff(cur, c.Data)), "\n"), "\n") {
			fmt.Fprintf(out, "    %s\n", l)
		}
	case syncgate.OpSymlink:
		fmt.Fprintf(out, "    symlink to %q\n", c.Target)
	}
	if a.env.StdinTTY {
		fmt.Fprint(out, "Save it to your checkout? [y/N] ")
		line, _ := readLine(a.env.Stdin)
		if l := strings.TrimSpace(line); l == "y" || l == "Y" || l == "yes" || l == "YES" {
			return a.reviewApply(store, id) == 0
		}
	}
	fmt.Fprintf(out, "It is not in effect until you apply it:\n  sandbox sync review --apply %s\n", id)
	return false
}

// visible is s with its control characters, other than tabs and newlines, spelled out: a held change is
// the VM's text, and an escape sequence in it could hide from the operator what they are approving.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			fmt.Fprintf(&b, "<U+%04X>", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// line is visible for text printed within a line.
func line(s string) string {
	return strings.NewReplacer("\n", "<U+000A>", "\t", "<U+0009>").Replace(visible(s))
}

// sayRestored tells the operator which policy files a pass put back.
func (a *app) sayRestored(prefix string, rep syncengine.Report) {
	if len(rep.Restored) > 0 {
		fmt.Fprintf(a.env.Stdout, "%sthe VM's copy had its own %s; using yours. The other version is held: sandbox sync review\n",
			prefix, line(strings.Join(rep.Restored, ", ")))
	}
}
