// Package imagesig checks a release's signature (design 5.3.2, §10; owner decision 2026-11-28:
// keyless cosign, verified with sigstore-go): a Sigstore bundle whose certificate was issued by
// Sigstore's Fulcio to this project's release workflow (GitHub's OIDC issuer), whose signature
// covers exactly the bytes fetched, and whose signing is recorded in Sigstore's transparency log
// while the certificate was valid. Sigstore's trusted root is pinned in the binary
// (trusted_root.json, refreshed with tools/trustedroot), so verifying needs no network.
//
// This is the only host package allowed sigstore-go (design 5.1.1's third-party rule).
package imagesig

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

//go:embed trusted_root.json
var trustedRootJSON []byte

// Identity is who may sign: the certificate's OIDC issuer and its subject (SAN) pattern.
type Identity struct {
	Issuer   string
	SANRegex string
}

// Release is this project's release workflow, run from master.
var Release = Identity{
	Issuer:   "https://token.actions.githubusercontent.com",
	SANRegex: `^https://github\.com/samaritanark/agent-sandboxes/\.github/workflows/release\.yaml@refs/heads/master$`,
}

// TrustedRoot is Sigstore's public-good trusted root pinned in the binary.
func TrustedRoot() (root.TrustedMaterial, error) {
	return root.NewTrustedRootFromJSON(trustedRootJSON)
}

// Verify checks bundleJSON (a Sigstore bundle) for the artifact whose SHA-256 digest is digest
// ("sha256:<hex>"), signed by id, against trusted.
func Verify(trusted root.TrustedMaterial, id Identity, bundleJSON []byte, digest string) error {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("not a Sigstore bundle: %w", err)
	}
	return verifyEntity(trusted, id, &b, digest)
}

func verifyEntity(trusted root.TrustedMaterial, id Identity, entity verify.SignedEntity, digest string) error {
	hexDigest, ok := strings.CutPrefix(digest, "sha256:")
	raw, err := hex.DecodeString(hexDigest)
	if !ok || err != nil || len(raw) != 32 {
		return fmt.Errorf("%q is not a sha256 digest", digest)
	}
	if id.Issuer == "" || id.SANRegex == "" {
		return errors.New("no signer identity to check against")
	}
	// one transparency-log entry and its integrated time: the proof the signing happened while
	// the short-lived certificate was valid
	v, err := verify.NewVerifier(trusted, verify.WithTransparencyLog(1), verify.WithIntegratedTimestamps(1))
	if err != nil {
		return err
	}
	cid, err := verify.NewShortCertificateIdentity(id.Issuer, "", "", id.SANRegex)
	if err != nil {
		return err
	}
	if _, err := v.Verify(entity, verify.NewPolicy(verify.WithArtifactDigest("sha256", raw), verify.WithCertificateIdentity(cid))); err != nil {
		return fmt.Errorf("the signature does not verify: %w", err)
	}
	return nil
}
