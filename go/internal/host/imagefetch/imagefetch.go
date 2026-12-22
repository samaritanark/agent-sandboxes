// Package imagefetch fetches the appliance image from an OCI registry (design 5.3.2, §10): the
// image for this host's architecture, published as an OCI artifact (by default under
// ghcr.io/samaritanark/agent-sandboxes-image), downloaded with its digest checked as it streams,
// and decompressed to the raw disk the drivers take. A mirror of the same artifact in an internal
// registry serves air-gapped installs.
//
// The digest proves the download is the artifact the registry named, not that the project
// published it: that is the signature's job. Fetch refuses to return an image its Verifier has not
// accepted, and there is no default Verifier, so nothing fetched is used until signature
// verification exists.
//
// The standard library only (design 5.1.1's third-party rule): the registry API is plain HTTPS.
package imagefetch

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The artifact's media types (the project's own: it is a disk, not a container image).
const (
	ArtifactType = "application/vnd.samaritanark.sandbox.appliance.v1"
	// DiskLayer is the raw disk, gzip-compressed (the stdlib reads gzip; the disk's empty space
	// compresses to almost nothing).
	DiskLayer = "application/vnd.samaritanark.sandbox.appliance.disk.raw.v1+gzip"
	// VersionAnnotation carries the image's IMAGE_VERSION.
	VersionAnnotation = "org.opencontainers.image.version"
	// BundleType is a Sigstore bundle, published as an artifact of its own under the tag
	// BundleTag(manifest digest).
	BundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"

	mediaIndex    = "application/vnd.oci.image.index.v1+json"
	mediaManifest = "application/vnd.oci.image.manifest.v1+json"
)

// DefaultRepository is where releases are published (OQ-04: ghcr.io).
const DefaultRepository = "ghcr.io/samaritanark/agent-sandboxes-image"

const (
	maxManifest = 1 << 20  // an index or manifest
	maxToken    = 64 << 10 // a token response
	maxBundle   = 1 << 20  // a Sigstore bundle
	// MaxDisk bounds the decompressed disk.
	MaxDisk = 64 << 30
)

// Ref is a parsed reference: registry host, repository, and a tag or a digest.
type Ref struct {
	Registry, Repository, Tag, Digest string
}

var (
	repoRE       = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	tagRE        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	versionTagRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.`)
	digestRE     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostRE       = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
)

// ParseRef reads "host/repo:tag" or "host/repo@sha256:...". The registry host is required: an
// image is never looked up on a default registry by accident.
func ParseRef(s string) (Ref, error) {
	var r Ref
	rest := s
	if i := strings.Index(rest, "@"); i >= 0 {
		r.Digest, rest = rest[i+1:], rest[:i]
		if !digestRE.MatchString(r.Digest) {
			return r, fmt.Errorf("%q: not a sha256 digest", s)
		}
	}
	host, path, ok := strings.Cut(rest, "/")
	if !ok || !hostRE.MatchString(host) || !strings.ContainsAny(host, ".:") {
		return r, fmt.Errorf("%q: name the registry host (for example %s:VERSION)", s, DefaultRepository)
	}
	if r.Digest == "" {
		if i := strings.LastIndex(path, ":"); i >= 0 {
			r.Tag, path = path[i+1:], path[:i]
			if !tagRE.MatchString(r.Tag) {
				return r, fmt.Errorf("%q: not a valid tag", s)
			}
		} else {
			return r, fmt.Errorf("%q: give a version tag or a digest", s)
		}
	}
	if !repoRE.MatchString(path) {
		return r, fmt.Errorf("%q: not a valid repository", s)
	}
	r.Registry, r.Repository = host, path
	return r, nil
}

func (r Ref) String() string {
	if r.Digest != "" {
		return r.Registry + "/" + r.Repository + "@" + r.Digest
	}
	return r.Registry + "/" + r.Repository + ":" + r.Tag
}

// Verifier accepts or refuses the artifact whose manifest has the given digest, given the
// Sigstore bundle published for it (the signature check against the project's pinned identity).
// nil refuses everything.
type Verifier func(ctx context.Context, ref Ref, manifestDigest string, bundle []byte) error

// BundleTag is the tag a manifest's signature bundle is published under (release.yaml):
// "sha256-<hex>.sigstore".
func BundleTag(manifestDigest string) string {
	return strings.Replace(manifestDigest, ":", "-", 1) + ".sigstore"
}

// ErrNoVerifier is Fetch's answer while no signature verification exists.
var ErrNoVerifier = errors.New("images from a registry cannot be verified yet (signed releases are not published); use a development image with --dev-image")

// Fetcher fetches images.
type Fetcher struct {
	Client *http.Client // http.DefaultClient when nil
	// Insecure allows plain HTTP to the registry (tests and a local mirror only).
	Insecure bool
	Verify   Verifier
	Arch     string // the image's architecture: amd64 or arm64
	Cache    string // the directory downloads are kept in (~/.sandbox/cache/images)

	token string
}

// Image is a fetched image.
type Image struct {
	Path    string // the raw disk
	Version string // its IMAGE_VERSION, from the manifest
	Digest  string // the manifest's digest, which the Verifier accepted
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform,omitempty"`
}

type manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Manifests     []descriptor      `json:"manifests"` // an index
	Layers        []descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations"`
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return http.DefaultClient
}

func (f *Fetcher) url(r Ref, kind, ref string) string {
	scheme := "https"
	if f.Insecure {
		scheme = "http"
	}
	return scheme + "://" + r.Registry + "/v2/" + r.Repository + "/" + kind + "/" + ref
}

// get does a GET, answering a Bearer challenge once with an anonymous token for pull.
func (f *Fetcher) get(ctx context.Context, r Ref, u string, accept []string) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		if f.token != "" {
			req.Header.Set("Authorization", "Bearer "+f.token)
		}
		resp, err := f.client().Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			ch := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if err := f.authenticate(ctx, r, ch); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("%s: %s", u, resp.Status)
		}
		return resp, nil
	}
	return nil, errors.New("the registry refused the token it issued")
}

// authenticate answers a challenge `Bearer realm="...",service="...",scope="..."` with an
// anonymous pull token from the realm, which must be HTTPS (or HTTP when Insecure).
func (f *Fetcher) authenticate(ctx context.Context, r Ref, challenge string) error {
	scheme, params, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return fmt.Errorf("the registry asks for %q authentication; only anonymous pull is supported", scheme)
	}
	p := map[string]string{}
	for _, kv := range splitParams(params) {
		k, v, _ := strings.Cut(kv, "=")
		p[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	realm, err := url.Parse(p["realm"])
	if err != nil || realm.Host == "" || !(realm.Scheme == "https" || f.Insecure && realm.Scheme == "http") {
		return fmt.Errorf("the registry's token service %q is not an HTTPS URL", p["realm"])
	}
	q := realm.Query()
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	q.Set("scope", "repository:"+r.Repository+":pull")
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the registry's token service: %s", resp.Status)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxToken)).Decode(&t); err != nil {
		return fmt.Errorf("the registry's token service: %w", err)
	}
	f.token = t.Token
	if f.token == "" {
		f.token = t.AccessToken
	}
	if f.token == "" {
		return errors.New("the registry's token service gave no token")
	}
	return nil
}

// splitParams splits a challenge's comma-separated parameters, keeping commas inside quotes.
func splitParams(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, c := range s {
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteRune(c)
		case c == ',' && !quoted:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	return append(out, cur.String())
}

// fetchManifest reads a manifest or index, checks it against digest when one is expected, and
// returns it with its own digest.
func (f *Fetcher) fetchManifest(ctx context.Context, r Ref, ref, want string) (manifest, string, error) {
	var m manifest
	resp, err := f.get(ctx, r, f.url(r, "manifests", ref), []string{mediaIndex, mediaManifest})
	if err != nil {
		return m, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return m, "", err
	}
	if len(b) > maxManifest {
		return m, "", errors.New("the registry's manifest is too large")
	}
	sum := sha256.Sum256(b)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if want != "" && got != want {
		return m, "", fmt.Errorf("the registry served a manifest whose digest is %s, not %s", got, want)
	}
	if err := json.Unmarshal(b, &m); err != nil || m.SchemaVersion != 2 {
		return m, "", errors.New("the registry's manifest is not an OCI manifest")
	}
	return m, got, nil
}

// Resolve finds the manifest of the image for f.Arch: through the index when the reference names
// one. It returns the manifest, its digest, and the image's version.
func (f *Fetcher) resolve(ctx context.Context, r Ref) (manifest, string, error) {
	ref := r.Tag
	if r.Digest != "" {
		ref = r.Digest
	}
	m, d, err := f.fetchManifest(ctx, r, ref, r.Digest)
	if err != nil {
		return m, "", err
	}
	if m.MediaType == mediaIndex || len(m.Manifests) > 0 {
		var pick *descriptor
		for i, e := range m.Manifests {
			if e.Platform != nil && e.Platform.OS == "linux" && e.Platform.Architecture == f.Arch && digestRE.MatchString(e.Digest) {
				pick = &m.Manifests[i]
				break
			}
		}
		if pick == nil {
			return m, "", fmt.Errorf("%s has no image for linux/%s", r, f.Arch)
		}
		if m, d, err = f.fetchManifest(ctx, r, pick.Digest, pick.Digest); err != nil {
			return m, "", err
		}
	}
	if m.ArtifactType != ArtifactType || len(m.Layers) != 1 || m.Layers[0].MediaType != DiskLayer || !digestRE.MatchString(m.Layers[0].Digest) {
		return m, "", fmt.Errorf("%s is not a sandbox appliance image", r)
	}
	return m, d, nil
}

// Fetch resolves ref for f.Arch, has the Verifier accept it, downloads its disk (checking its
// digest and size as it streams), and decompresses it into the cache. A disk already there under
// the same digest is not downloaded again.
func (f *Fetcher) Fetch(ctx context.Context, ref Ref, out io.Writer) (Image, error) {
	if f.Arch != "amd64" && f.Arch != "arm64" {
		return Image{}, fmt.Errorf("no appliance image for %q", f.Arch)
	}
	m, md, err := f.resolve(ctx, ref)
	if err != nil {
		return Image{}, err
	}
	if f.Verify == nil {
		return Image{}, ErrNoVerifier
	}
	bundle, err := f.bundle(ctx, ref, md)
	if err != nil {
		return Image{}, fmt.Errorf("%s: its signature: %w", ref, err)
	}
	if err := f.Verify(ctx, ref, md, bundle); err != nil {
		return Image{}, fmt.Errorf("%s: the signature check refused it: %w", ref, err)
	}
	version := m.Annotations[VersionAnnotation]
	if version == "" {
		version = m.Layers[0].Annotations[VersionAnnotation]
	}
	// a registry can answer a tag with any image the release workflow signed: an older one, say
	if ref.Digest == "" && versionTagRE.MatchString(ref.Tag) && strings.TrimPrefix(ref.Tag, "v") != version {
		return Image{}, fmt.Errorf("%s: the registry gave version %q for that tag", ref, version)
	}
	layer := m.Layers[0]
	if err := os.MkdirAll(f.Cache, 0o700); err != nil {
		return Image{}, err
	}
	disk := filepath.Join(f.Cache, strings.TrimPrefix(layer.Digest, "sha256:")+".raw")
	if st, err := os.Stat(disk); err == nil && st.Mode().IsRegular() {
		return Image{Path: disk, Version: version, Digest: md}, nil
	}
	if out != nil {
		fmt.Fprintf(out, "==> Downloading the sandbox appliance image %s (%s, %d MiB)...\n", ref, version, layer.Size>>20)
	}
	resp, err := f.get(ctx, ref, f.url(ref, "blobs", layer.Digest), nil)
	if err != nil {
		return Image{}, err
	}
	defer resp.Body.Close()
	tmp, err := os.CreateTemp(f.Cache, ".download-*")
	if err != nil {
		return Image{}, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	// the compressed stream is hashed as it is read; the disk is written only if it matches
	gz, err := gzip.NewReader(io.TeeReader(io.LimitReader(resp.Body, layer.Size+1), h))
	if err != nil {
		tmp.Close()
		return Image{}, fmt.Errorf("the image's disk: %w", err)
	}
	n, err := io.Copy(tmp, io.LimitReader(gz, MaxDisk+1))
	if err == nil {
		// drain what gzip did not need, so the whole blob is hashed
		_, err = io.Copy(io.Discard, io.TeeReader(io.LimitReader(resp.Body, layer.Size+1), h))
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Image{}, fmt.Errorf("downloading the image's disk: %w", err)
	}
	if n > MaxDisk {
		return Image{}, errors.New("the image's disk is larger than any appliance image")
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != layer.Digest {
		return Image{}, fmt.Errorf("the downloaded disk's digest is %s, not %s; nothing was kept", got, layer.Digest)
	}
	if err := os.Rename(tmp.Name(), disk); err != nil {
		return Image{}, err
	}
	return Image{Path: disk, Version: version, Digest: md}, nil
}

// bundle fetches the Sigstore bundle published for the manifest md: an artifact under
// BundleTag(md) whose one layer is the bundle, checked against its digest.
func (f *Fetcher) bundle(ctx context.Context, r Ref, md string) ([]byte, error) {
	m, _, err := f.fetchManifest(ctx, r, BundleTag(md), "")
	if err != nil {
		return nil, fmt.Errorf("no signature is published for it: %w", err)
	}
	if m.ArtifactType != BundleType || len(m.Layers) != 1 || m.Layers[0].MediaType != BundleType ||
		!digestRE.MatchString(m.Layers[0].Digest) || m.Layers[0].Size > maxBundle {
		return nil, errors.New("what is published as its signature is not a Sigstore bundle")
	}
	resp, err := f.get(ctx, r, f.url(r, "blobs", m.Layers[0].Digest), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); len(b) > maxBundle || "sha256:"+hex.EncodeToString(sum[:]) != m.Layers[0].Digest {
		return nil, errors.New("the signature bundle does not match its digest")
	}
	return b, nil
}
