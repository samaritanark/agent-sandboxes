package imagesig

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"
)

const (
	releaseSAN = "https://github.com/samaritanark/agent-sandboxes/.github/workflows/release.yaml@refs/heads/master"
	github     = "https://token.actions.githubusercontent.com"
)

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// TestVerify: with a virtual Sigstore (its own Fulcio, Rekor, and timestamps, real signatures),
// a manifest signed by the release workflow verifies for its own digest only; another workflow,
// a fork, another issuer, or another Sigstore's root does not.
func TestVerify(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schemaVersion":2,"artifactType":"application/vnd.samaritanark.sandbox.appliance.v1"}`)
	signed, err := vs.Sign(releaseSAN, github, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyEntity(vs, Release, signed, sum(manifest)); err != nil {
		t.Fatalf("the release's own signature: %v", err)
	}
	if err := verifyEntity(vs, Release, signed, sum([]byte("another manifest"))); err == nil {
		t.Error("verified for another manifest's digest")
	}
	for name, who := range map[string][2]string{
		"a fork":             {"https://github.com/someone/agent-sandboxes/.github/workflows/release.yaml@refs/heads/master", github},
		"another workflow":   {"https://github.com/samaritanark/agent-sandboxes/.github/workflows/test.yaml@refs/heads/master", github},
		"a pull request":     {"https://github.com/samaritanark/agent-sandboxes/.github/workflows/release.yaml@refs/pull/7/merge", github},
		"another issuer":     {releaseSAN, "https://accounts.google.com"},
		"a lookalike suffix": {releaseSAN + "x", github},
	} {
		e, err := vs.Sign(who[0], who[1], manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyEntity(vs, Release, e, sum(manifest)); err == nil {
			t.Errorf("%s verified", name)
		}
	}
	other, _ := ca.NewVirtualSigstore()
	if err := verifyEntity(other, Release, signed, sum(manifest)); err == nil {
		t.Error("verified against another Sigstore's root")
	}
	for _, bad := range []string{"", "sha256:12", "md5:" + strings.Repeat("0", 32), strings.TrimPrefix(sum(manifest), "sha256:")} {
		if err := verifyEntity(vs, Release, signed, bad); err == nil {
			t.Errorf("digest %q accepted", bad)
		}
	}
	if err := verifyEntity(vs, Identity{}, signed, sum(manifest)); err == nil {
		t.Error("no identity accepted")
	}
}

func TestVerifyBundleJSON(t *testing.T) {
	tr, err := TrustedRoot()
	if err != nil {
		t.Fatalf("the pinned trusted root: %v", err)
	}
	for _, b := range []string{"", "{}", "not json", `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`} {
		if err := Verify(tr, Release, []byte(b), sum([]byte("x"))); err == nil {
			t.Errorf("%q verified", b)
		}
	}
}

// TestReleaseIdentity: the pinned identity is the release workflow on master, anchored.
func TestReleaseIdentity(t *testing.T) {
	re := regexp.MustCompile(Release.SANRegex)
	if !re.MatchString(releaseSAN) || re.MatchString("x"+releaseSAN) || re.MatchString(releaseSAN+"/") || Release.Issuer != github {
		t.Errorf("%+v", Release)
	}
}
