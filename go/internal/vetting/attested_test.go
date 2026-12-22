package vetting

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

type vetRepo struct {
	t         *testing.T
	dir, home string
	key       string
	c         Ctx
}

func (r vetRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "user.name=t", "-c", "user.email=t@e", "-c", "commit.gpgsign=false",
		"-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "gpg.format=ssh", "-c", "user.signingkey=" + r.key}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r vetRepo) write(p, s string) { r.t.Helper(); writeFile(r.t, filepath.Join(r.dir, p), s) }

func (r vetRepo) commit(msg string) string {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", msg)
	return r.git("rev-parse", "HEAD")
}

func (r vetRepo) status() string { return strings.SplitN(r.c.StatusRepo(r.dir), "\t", 2)[0] }

// forge puts content in the object store under id, whatever id is the hash of.
func (r vetRepo) forge(id, typ string, content []byte) {
	r.t.Helper()
	p := filepath.Join(r.dir, ".git", "objects", id[:2], id[2:])
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.Remove(p)
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	fmt.Fprintf(z, "%s %d\x00", typ, len(content))
	z.Write(content)
	z.Close()
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// newVetRepo is a repository whose first commit is attested.
func newVetRepo(t *testing.T) (r vetRepo, vetted string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	r = vetRepo{t: t, dir: filepath.Join(tmp, "repo"), home: tmp, key: filepath.Join(tmp, "id")}
	os.MkdirAll(r.dir, 0o755)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "op@example.com", "-f", r.key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pub, _ := os.ReadFile(r.key + ".pub")
	roots := filepath.Join(tmp, "allowed_signers")
	writeFile(t, roots, "op@example.com "+string(pub))
	r.c = Ctx{TrustRootDefault: roots, TagPrefix: "agent-vetted/", Now: func() int64 { return 0 }, Stderr: &bytes.Buffer{}}
	r.c.Home, r.c.UserConfig = tmp, filepath.Join(tmp, "user.yaml")
	writeFile(t, r.c.UserConfig, "vetting_exceptions_from_commit: true\n")
	r.git("init", "-q", "-b", "main")
	r.write(".sandbox/config.yaml", "extra_allowed_domains:\n  - good.example.com\n")
	r.write(".betterleaksignore", "ok.txt:r:1\n")
	r.write("ok.txt", "x\n")
	vetted = r.commit("one")
	r.git("tag", "-s", "agent-vetted/"+vetted, "-m", "vetted")
	return r, vetted
}

const evilCfg, evilIgn = "extra_allowed_domains:\n  - evil.example.net\n", "tfvars:r:1\n"

// honored is what the gates take from the repository on the attestation's authority.
func (r vetRepo) honored() string {
	return strings.Join(append(r.c.VettedRepoAllowedDomains(r.dir), r.c.VettedAcceptedFingerprints(r.dir, "false")...), " ")
}

// TestAttestedContent: whatever an agent does to the copy's .git, a repository is vetted only by a
// signed tag of its own name for an ancestor of HEAD, and grants only what that commit has.
func TestAttestedContent(t *testing.T) {
	const good = "good.example.com ok.txt:r:1"
	gitFile := func(r vetRepo, p, s string) { writeFile(r.t, filepath.Join(r.dir, ".git", p), s) }
	blob := func(r vetRepo, s string) string {
		p := filepath.Join(r.home, "blob")
		writeFile(r.t, p, s)
		return r.git("hash-object", "-w", p)
	}
	for _, c := range []struct {
		name         string
		do           func(r vetRepo, vetted string)
		status, want string
		legacy       string // what the bash granted, for the attacks
	}{
		{"untouched", func(vetRepo, string) {}, "vetted", good, ""},
		{"a later commit changes the lists", func(r vetRepo, _ string) {
			r.write(".sandbox/config.yaml", evilCfg)
			r.write(".betterleaksignore", evilIgn)
			r.commit("agent")
		}, "vetted", good, "evil.example.net ok.txt:r:1"},
		{"replaced blobs", func(r vetRepo, v string) {
			r.git("replace", r.git("rev-parse", v+":.sandbox/config.yaml"), blob(r, evilCfg))
			r.git("replace", r.git("rev-parse", v+":.betterleaksignore"), blob(r, evilIgn))
		}, "vetted", good, "evil.example.net tfvars:r:1"},
		{"an altered blob", func(r vetRepo, v string) {
			r.forge(r.git("rev-parse", v+":.sandbox/config.yaml"), "blob", []byte(evilCfg))
			r.forge(r.git("rev-parse", v+":.betterleaksignore"), "blob", []byte(evilIgn))
		}, "vetted", "", "evil.example.net tfvars:r:1"},
		{"an altered tree", func(r vetRepo, v string) {
			r.git("checkout", "-q", "-b", "side")
			r.write(".sandbox/config.yaml", evilCfg)
			r.write(".betterleaksignore", evilIgn)
			evil := r.commit("agent")
			r.git("checkout", "-q", "main")
			tree, err := exec.Command("git", "-C", r.dir, "cat-file", "tree", evil+"^{tree}").Output()
			if err != nil {
				r.t.Fatal(err)
			}
			r.forge(r.git("rev-parse", v+"^{tree}"), "tree", tree)
		}, "vetted", "", "evil.example.net tfvars:r:1"},
		{"a ref git finds before the tag", func(r vetRepo, v string) {
			r.git("checkout", "-q", "--orphan", "other")
			r.write(".sandbox/config.yaml", evilCfg)
			gitFile(r, "agent-vetted/"+v, r.commit("agent")+"\n")
		}, "unvetted", "", "evil.example.net ok.txt:r:1"},
		{"a ref git finds before a good tag", func(r vetRepo, v string) {
			r.git("checkout", "-q", "--orphan", "other")
			gitFile(r, "agent-vetted/"+v, r.commit("agent")+"\n")
			r.git("checkout", "-q", "main")
		}, "vetted", good, ""},
		{"a graft", func(r vetRepo, v string) {
			r.git("checkout", "-q", "--orphan", "other")
			r.write(".sandbox/config.yaml", evilCfg)
			gitFile(r, "info/grafts", r.commit("agent")+" "+v+"\n")
		}, "unvetted", "", "evil.example.net ok.txt:r:1"},
		{"an altered commit gives HEAD an attested parent", func(r vetRepo, v string) {
			r.git("checkout", "-q", "--orphan", "other")
			r.write(".sandbox/config.yaml", evilCfg)
			h := r.commit("agent")
			r.forge(h, "commit", []byte(strings.Replace(r.git("cat-file", "commit", h), "\nauthor", "\nparent "+v+"\nauthor", 1)+"\n"))
		}, "unvetted", "", ""},
		{"another signed tag under the prefix", func(r vetRepo, v string) {
			r.git("tag", "-d", "agent-vetted/"+v)
			r.git("tag", "-s", "v1.0", "-m", "release")
			r.git("update-ref", "refs/tags/agent-vetted/x", r.git("rev-parse", "refs/tags/v1.0"))
		}, "unvetted", "", good},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, v := newVetRepo(t)
			c.do(r, v)
			if c.legacy != "" {
				if got := r.honored(); got != c.legacy {
					t.Errorf("legacy: %q", got)
				}
			}
			defer deviation.Force(deviation.AttestedContent)()
			defer deviation.Force(deviation.BlobOnlyIgnoreFiles)()
			if got := r.status(); got != c.status {
				t.Errorf("status %s: %s", got, r.c.StatusRepo(r.dir))
			}
			if got := r.honored(); got != c.want {
				t.Errorf("honored %q", got)
			}
		})
	}
}

// TestSignShowsWhatItGrants: Prepare lists the domains the signature opens where the overlay honors
// them, and does not go on over an altered object.
func TestSignShowsWhatItGrants(t *testing.T) {
	r, v := newVetRepo(t)
	defer deviation.Force(deviation.AttestedContent)()
	bin := t.TempDir() // Prepare only looks for the tools: Scan below stands in for them
	for _, n := range []string{"betterleaks", "jq"} {
		os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o755)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	r.git("tag", "-d", "agent-vetted/"+v)
	a := Attester{Ctx: r.c, Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Warn: func(string) {}, Scan: func(string, string) []string { return nil }}
	const tagger = "Op <op@example.com> 1800000000 +0000"
	if p, err := a.Prepare(r.dir, "", tagger); err != nil || len(p.Domains) != 0 {
		t.Errorf("not honored: %v %v", p.Domains, err)
	}
	a.SandboxOverlay = filepath.Join(r.home, "ov")
	writeFile(t, filepath.Join(a.SandboxOverlay, "config.yaml"), "honor_repo_allowed_domains: true\n")
	if p, err := a.Prepare(r.dir, "", tagger); err != nil || !slices.Equal(p.Domains, []string{"good.example.com"}) {
		t.Errorf("honored: %v %v", p.Domains, err)
	}
	r.forge(r.git("rev-parse", v+":.betterleaksignore"), "blob", nil)
	if _, err := a.Prepare(r.dir, "", tagger); err == nil || !strings.Contains(err.Error(), "altered") {
		t.Errorf("an altered ignore file: %v", err)
	}
}

// TestCleanTreeChecked: vetting_require_clean_worktree sees a change the copy's index or
// configuration hides, and refuses when it cannot tell.
func TestCleanTreeChecked(t *testing.T) {
	lfs := "version https://git-lfs.github.com/spec/v1\noid sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881\nsize 1\n" // "x"
	for _, c := range []struct {
		name string
		do   func(r vetRepo)
		want string
	}{
		{"clean", func(vetRepo) {}, "vetted"},
		{"ignored file", func(r vetRepo) { r.write("out/x", "x") }, "vetted"},
		{"CRLF", func(r vetRepo) { r.write("sub/a.txt", "a\r\nb\r\n") }, "vetted"},
		{"LFS content", func(r vetRepo) { r.write("big.bin", "x") }, "vetted"},
		{"other LFS content", func(r vetRepo) { r.write("big.bin", "y") }, "dirty"},
		{"edit", func(r vetRepo) { r.write("ok.txt", "y\n") }, "dirty"},
		{"edit marked unchanged", func(r vetRepo) { r.git("update-index", "--assume-unchanged", "ok.txt"); r.write("ok.txt", "y\n") }, "dirty"},
		{"staged", func(r vetRepo) { r.write("new", "y\n"); r.git("add", "new") }, "dirty"},
		{"staged, then ignored", func(r vetRepo) { r.write("sub/new", "y\n") }, "dirty"},
		{"untracked", func(r vetRepo) { r.write("CLAUDE.md", "y\n") }, "dirty"},
		{"untracked, hidden by config", func(r vetRepo) {
			r.write("CLAUDE.md", "y\n")
			r.git("config", "status.showUntrackedFiles", "no")
		}, "dirty"},
		{"untracked, excluded", func(r vetRepo) {
			r.write("CLAUDE.md", "y\n")
			writeFile(r.t, filepath.Join(r.dir, ".git/info/exclude"), "CLAUDE.md\n")
		}, "dirty"},
		{"another work tree", func(r vetRepo) { r.write("CLAUDE.md", "y\n"); r.git("config", "core.worktree", r.home+"/elsewhere") }, "dirty"},
		{"deleted", func(r vetRepo) { os.Remove(filepath.Join(r.dir, "ok.txt")) }, "dirty"},
		{"executable", func(r vetRepo) { os.Chmod(filepath.Join(r.dir, "ok.txt"), 0o755) }, "dirty"},
		{"a link to the same content", func(r vetRepo) {
			os.Rename(filepath.Join(r.dir, "sub"), filepath.Join(r.dir, "out", "sub"))
			os.Symlink("out/sub", filepath.Join(r.dir, "sub"))
		}, "dirty"},
		{"a link elsewhere", func(r vetRepo) { os.Remove(filepath.Join(r.dir, "ln")); os.Symlink("sub", filepath.Join(r.dir, "ln")) }, "dirty"},
		{"git fails", func(r vetRepo) {
			r.write("CLAUDE.md", "y\n")
			f, _ := os.OpenFile(filepath.Join(r.dir, ".git/config"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("[status]\n\tshowUntrackedFiles = bogus\n")
			f.Close()
		}, "dirty"},
		{"an altered tree", func(r vetRepo) { r.forge(r.git("rev-parse", "HEAD^{tree}"), "tree", nil) }, "error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, _ := newVetRepo(t)
			r.write(".gitignore", "out/\n")
			r.write("sub/a.txt", "a\nb\n")
			r.write("out/y", "y")
			r.write("big.bin", lfs)
			os.Symlink("ok.txt", filepath.Join(r.dir, "ln"))
			r.commit("two")
			writeFile(t, r.c.UserConfig, "vetting_require_clean_worktree: true\n")
			defer deviation.Force(deviation.AttestedContent)()
			defer deviation.Force(deviation.CleanTreeChecked)()
			c.do(r)
			if got := r.status(); got != c.want {
				t.Errorf("%s", r.c.StatusRepo(r.dir))
			}
		})
	}
}
