package gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/config"
	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

// scannerEnv is an environment with the stub scanner on PATH and a repository to scan.
func scannerEnv(t *testing.T) (e config.Env, repo, log string) {
	t.Helper()
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	repo = filepath.Join(tmp, "repo")
	for _, d := range []string{"repo", "scen", "home", "tmp", "cache", "ov"} {
		os.MkdirAll(filepath.Join(tmp, d), 0o755)
	}
	os.WriteFile(filepath.Join(tmp, "scen", "ws.json"), []byte("[]"), 0o644)
	stub, _ := filepath.Abs(filepath.Join(scanBase, "stub"))
	log = filepath.Join(tmp, "stub.log")
	t.Setenv("PATH", stub+":"+os.Getenv("PATH"))
	t.Setenv("STUB_ROOT", tmp)
	t.Setenv("STUB_LOG", log)
	t.Setenv("STUB_SCEN", filepath.Join(tmp, "scen"))
	return config.Env{Home: filepath.Join(tmp, "home"), TmpDir: filepath.Join(tmp, "tmp"), CacheDir: filepath.Join(tmp, "cache"),
		UserConfig: filepath.Join(tmp, "user.yaml"), SandboxOverlay: filepath.Join(tmp, "ov")}, repo, log
}

func TestCheckScanner(t *testing.T) {
	e, repo, log := scannerEnv(t)
	t.Setenv("STUB_VERSION", "2.0.3")
	if err := CheckScanner(); err != nil {
		t.Fatalf("legacy: %v", err)
	}
	defer deviation.Force(deviation.ScannerVersion)()
	for v, want := range map[string]string{
		"1.8.1": "", "v1.10.1": "", "1.11.0-rc.1": "",
		"2.0.3": "supports betterleaks v1 only", "v2.0.0-rc.1": "supports betterleaks v1 only", "10.0.0": "supports betterleaks v1 only",
		"": "could not read", "dev": "could not read", "1": "could not read", "1.8.1\n2.0.3": "could not read",
	} {
		t.Setenv("STUB_VERSION", v)
		os.Remove(log)
		err := CheckScanner()
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", v, err)
		}
		// the scan, and the gate over it, refuse without running the scanner
		rows := ScanRepoSecrets(e, repo, "", nil)
		if refused := len(rows) == 1 && strings.HasPrefix(rows[0], "error\t"); refused != (want != "") {
			t.Errorf("%q: scan: %q", v, rows)
		}
		if _, err := os.Stat(log); (err == nil) != (want == "") {
			t.Errorf("%q: scanned: %v", v, err == nil)
		}
	}
	t.Setenv("STUB_VERSION", "2.0.3")
	var o, w bytes.Buffer
	if rc, _ := SecretGateRepos(GateDeps{Out: &o, Err: &w}, "", "", "", []string{repo}); rc != 1 ||
		!strings.Contains(w.String(), "ERROR: betterleaks 2.0.3 is installed, but this sandbox release supports betterleaks v1 only.") {
		t.Errorf("gate: %d %s", rc, w.String())
	}
}

func TestV2OnlyConfig(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.toml")
	for _, c := range []struct{ toml, want string }{
		{"[extend]\nuseDefault = true\n[[allowlists]]\npaths = ['''x''']\n", ""},
		{"minVersion = \"8.25.0\"\n", ""}, // v1: a Gitleaks version
		{"betterleaksMinVersion = \"1.8.0\"\n", ""},
		{"minVersion = \"2.0.0\" # v2\n", `minVersion = "2.0.0"`},
		{"title = 'x'\n'minVersion' = 'v2.1'\n", `'minVersion' = 'v2.1'`},
		{"betterleaksMinVersion = \"2.0.0\"\n", `betterleaksMinVersion = "2.0.0"`},
		{"# minVersion = \"2.0.0\"\n", ""},
		{"[[rules]]\nid = 'a'\nvalueGroup = 1\n", "valueGroup"},
		{"[[rules]]\nanalyze = '''\nx\n'''\n", "analyze"},
		{"[[rules]]\nrevoke = 'x'\n", "revoke"},
		{"[[rules]]\nid = 'a'\n[[rules.tests]]\n", "[[rules.tests]]"},
		// text inside strings is not configuration, and what follows them is
		{"description = '''\nminVersion = \"2.0.0\"\n'''\n", ""},
		{"description = \"it's\"\nminVersion = \"2.0.0\"\n", `minVersion = "2.0.0"`},
		{"description = \"\"\"\n[x]\n\"\"\"\nminVersion = \"2.0.0\"\n", `minVersion = "2.0.0"`},
		{"[[rules]]\nregex = '''a''' # '''\nrevoke = 'x'\n", "revoke"},
		{"[[rules]]\nregex = '''a\"\"\"b'''\nrevoke = 'x'\n", "revoke"},
		{"[[rules]]\nminVersion = \"2.0.0\"\n", ""}, // only the top level's counts
		// filters exist in both
		{"prefilter = '''x'''\nfilter = 'y'\n[[rules]]\nvalidate = 'z'\n", ""},
	} {
		os.WriteFile(f, []byte(c.toml), 0o644)
		if got := v2OnlyConfig(f); got != c.want {
			t.Errorf("%q: got %q, want %q", c.toml, got, c.want)
		}
	}
}

const v2Config = "minVersion = \"2.0.0\"\n[extend]\nuseDefault = true\n"

// TestV2ConfigNotUsedWithV1: a config for v2, committed in the overlay or cached from its URL by an
// earlier release, is passed over for the generated one, with a warning; and the scan still runs.
func TestV2ConfigNotUsedWithV1(t *testing.T) {
	e, repo, log := scannerEnv(t)
	os.WriteFile(e.SandboxOverlay+"/config.yaml", nil, 0o644)
	scan := func() (string, string) {
		t.Helper()
		os.Remove(log)
		var w bytes.Buffer
		if rows := ScanRepoSecrets(e, repo, "", &w); len(rows) != 0 {
			t.Fatalf("%q", rows)
		}
		b, _ := os.ReadFile(log)
		return string(b), w.String()
	}
	for name, setup := range map[string]func(){
		"overlay file": func() { os.WriteFile(e.SandboxOverlay+"/betterleaks.toml", []byte(v2Config), 0o644) },
		"cached": func() {
			os.WriteFile(e.SandboxOverlay+"/config.yaml", []byte("leakscan_config_url: https://example.invalid/c.toml\n"), 0o644)
			os.WriteFile(e.CacheDir+"/betterleaks.toml", []byte(v2Config), 0o644)
			os.WriteFile(e.UserConfig, []byte("leakscan_config_source: https://example.invalid/c.toml\nleakscan_config_sha256: "+
				sha256File(e.CacheDir+"/betterleaks.toml")+"\n"), 0o644)
		},
	} {
		setup()
		if l, w := scan(); strings.Contains(l, "<gen-config>") || w != "" {
			t.Errorf("%s, legacy: %s %s", name, l, w)
		}
		restore := deviation.Force(deviation.ScannerVersion)
		if l, w := scan(); !strings.Contains(l, "<gen-config>") || !strings.Contains(w, "generated") {
			t.Errorf("%s: %s %s", name, l, w)
		}
		restore()
		os.Remove(e.SandboxOverlay + "/betterleaks.toml")
		os.WriteFile(e.SandboxOverlay+"/config.yaml", nil, 0o644) // each case starts without a URL
	}
}

// TestFetchRefusesV2Config: a shared config that moved to v2 is not adopted; the cached copy and its
// pin stay. curl and betterleaks are stand-ins (betterleaks passes any config, as v1 does).
func TestFetchRefusesV2Config(t *testing.T) {
	e, _, _ := scannerEnv(t)
	defer deviation.Force(deviation.ScannerVersion)()
	bin := t.TempDir()
	served := filepath.Join(bin, "served")
	os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\nfor o; do :; done\ncat '"+served+"' > \"$o\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "betterleaks"), []byte("#!/bin/sh\n[ \"$1\" = version ] && { echo \"$STUB_VERSION\"; exit; }\necho 'OK: 400 rules'\n"), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("STUB_VERSION", "1.8.1")
	os.WriteFile(e.SandboxOverlay+"/config.yaml", []byte("leakscan_config_url: https://example.invalid/c.toml\n"), 0o644)
	cache := e.CacheDir + "/betterleaks.toml"
	fetch := func(body string) (warnings string) {
		os.WriteFile(served, []byte(body), 0o644)
		FetchLeakscanConfig(e, FetchEnv{}, func(m string) { warnings += m }, &bytes.Buffer{})
		return warnings
	}
	v1 := "[extend]\nuseDefault = true\n"
	if w := fetch(v1); w != "" || operatorConfig(e, nil) != cache {
		t.Fatalf("v1 config: %q", w)
	}
	kept := func(what string) {
		t.Helper()
		if b, _ := os.ReadFile(cache); string(b) != v1 || operatorConfig(e, nil) != cache {
			t.Errorf("%s: the cached copy was not kept: %q", what, b)
		}
		if left, _ := filepath.Glob(e.CacheDir + "/fetch-*"); len(left) != 0 {
			t.Errorf("%s: left %v", what, left)
		}
	}
	if w := fetch(v2Config); !strings.Contains(w, "written for betterleaks v2") {
		t.Errorf("v2 config: %q", w)
	}
	kept("v2 config")
	t.Setenv("STUB_VERSION", "2.0.3")
	if w := fetch(v1 + "# changed\n"); !strings.Contains(w, "supports betterleaks v1 only") {
		t.Errorf("v2 scanner: %q", w)
	}
	kept("v2 scanner")
}
