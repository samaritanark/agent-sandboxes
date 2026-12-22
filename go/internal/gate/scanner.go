package gate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
)

// The scanner's major version decides its command line, report shape, config fields, and
// ignore-file format: betterleaks v2 changed all four (`fs` for `dir`, an object for the JSON
// array, [[allowlists]] refused, value hashes for path:rule:line). betterleaksRun, LeakscanConfig,
// and the report readers here speak v1. To support v2 beside it, give those a v2 form and add 2 to
// supportedScannerMajors; everything that scans already asks CheckScanner first.
var supportedScannerMajors = map[int]bool{1: true}

var scannerVersion = regexp.MustCompile(`^v?([0-9]{1,6})\.[0-9]+\.[0-9]+([-+.][0-9A-Za-z.+-]*)?$`)

// scannerMajor is the installed betterleaks' major version, and the version as it prints it.
func scannerMajor() (major int, version string, err error) {
	out, err := exec.Command("betterleaks", "version").Output()
	if err != nil {
		return 0, "", fmt.Errorf("could not read the betterleaks version ('betterleaks version': %v)", err)
	}
	version = strings.TrimSpace(string(out))
	m := scannerVersion.FindStringSubmatch(version)
	if m == nil {
		return 0, "", errors.New("could not read the betterleaks version ('betterleaks version' printed no version number)")
	}
	major, _ = strconv.Atoi(m[1])
	return major, version, nil
}

// CheckScanner reports why the installed betterleaks cannot be used, or nil. A version that cannot
// be read is refused too: the gate must not guess how to drive its scanner.
func CheckScanner() error {
	if !deviation.Fixed(deviation.ScannerVersion) {
		return nil
	}
	major, version, err := scannerMajor()
	if err != nil {
		return err
	}
	if !supportedScannerMajors[major] {
		return fmt.Errorf("betterleaks %s is installed, but this sandbox release supports betterleaks v1 only", version)
	}
	return nil
}

var (
	tomlMinVersion = regexp.MustCompile(`^\s*["']?(minVersion|betterleaksMinVersion)["']?\s*=\s*["']\s*v?([0-9]{1,6})(\.|["'])`)
	tomlV2Rule     = regexp.MustCompile(`^\s*["']?(valueGroup|analyze|revoke)["']?\s*=`)
	tomlV2Tests    = regexp.MustCompile(`^\s*\[\[\s*rules\s*\.\s*tests\s*\]\]`)
)

// v2OnlyConfig says what in a betterleaks config is meant for v2, or "" when nothing is. v1 does
// not refuse such a config: it ignores fields it does not know and only logs a version it does not
// meet, so `config check` passes and the scan quietly differs from the one the author wrote.
//
// In v1, minVersion is a Gitleaks version (8.x), and in v2 a Betterleaks version, so 2 to 7 can
// only be the latter. A config that uses nothing v2-only and sets no version is not recognised.
func v2OnlyConfig(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	inTable, quote := false, ""
	for _, l := range strings.Split(string(b), "\n") {
		if quote != "" { // inside a multi-line string
			i := strings.Index(l, quote)
			if i < 0 {
				continue
			}
			l, quote = l[i+3:], ""
		} else {
			if tomlV2Tests.MatchString(l) {
				return "[[rules.tests]]"
			}
			if strings.HasPrefix(strings.TrimSpace(l), "[") {
				inTable = true
			}
			if m := tomlMinVersion.FindStringSubmatch(l); m != nil && !inTable {
				if n, _ := strconv.Atoi(m[2]); n >= 2 && (n < 8 || m[1] == "betterleaksMinVersion") {
					return strings.TrimSpace(strings.SplitN(l, "#", 2)[0])
				}
			}
			if m := tomlV2Rule.FindStringSubmatch(l); m != nil && inTable {
				return m[1]
			}
		}
		quote = openQuote(l)
	}
	return ""
}

// openQuote is the delimiter of the multi-line TOML string that l leaves open, or "".
func openQuote(l string) string {
	for i := 0; i < len(l); i++ {
		c := l[i]
		if c == '#' {
			return ""
		}
		if c != '"' && c != '\'' {
			continue
		}
		q := string(c)
		if strings.HasPrefix(l[i:], q+q+q) {
			end := strings.Index(l[i+3:], q+q+q)
			if end < 0 {
				return q + q + q
			}
			i += 3 + end + 2
			continue
		}
		for i++; i < len(l) && l[i] != c; i++ { // a one-line string
			if c == '"' && l[i] == '\\' {
				i++
			}
		}
	}
	return ""
}
