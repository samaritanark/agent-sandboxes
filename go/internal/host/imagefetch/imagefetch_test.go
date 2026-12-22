package imagefetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// registry is a fake OCI registry with Bearer token auth: one index for amd64 and arm64.
type registry struct {
	*httptest.Server
	blobs     map[string][]byte // by digest
	manifests map[string][]byte // by tag or digest
	pulls     int               // disk downloads
	disks     map[string]bool   // the disks' digests
	tamper    bool              // serve a changed disk
	realm     string            // the token realm advertised (default: this server)
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// newRegistry serves an index of two images, each its own disk; it returns the arm64 disk.
func newRegistry(t *testing.T) (*registry, []byte) {
	r := &registry{blobs: map[string][]byte{}, manifests: map[string][]byte{}, disks: map[string]bool{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.Close)
	disk := bytes.Repeat([]byte("arm64 appliance disk "), 5000)
	layer := gz(disk)
	r.blobs[digest(layer)] = layer
	amdLayer := gz(bytes.Repeat([]byte("amd64 appliance disk "), 5000))
	r.blobs[digest(amdLayer)] = amdLayer
	r.disks[digest(layer)], r.disks[digest(amdLayer)] = true, true
	mk := func(arch string, layerDigest string, size int) string {
		m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaManifest, "artifactType": ArtifactType,
			"config":      map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": digest([]byte("{}")), "size": 2},
			"layers":      []map[string]any{{"mediaType": DiskLayer, "digest": layerDigest, "size": size}},
			"annotations": map[string]string{VersionAnnotation: "3.0.1"}})
		r.manifests[digest(m)] = m
		return digest(m)
	}
	amd := mk("amd64", digest(amdLayer), len(amdLayer))
	arm := mk("arm64", digest(layer), len(layer))
	for _, d := range []string{amd, arm} { // each manifest's signature, as release.yaml publishes it
		b := []byte(`{"bundle-for":"` + d + `"}`)
		r.blobs[digest(b)] = b
		bm, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaManifest, "artifactType": BundleType,
			"layers": []map[string]any{{"mediaType": BundleType, "digest": digest(b), "size": len(b)}}})
		r.manifests[BundleTag(d)] = bm
	}
	idx, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaIndex, "manifests": []map[string]any{
		{"mediaType": mediaManifest, "digest": amd, "size": len(r.manifests[amd]), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		{"mediaType": mediaManifest, "digest": arm, "size": len(r.manifests[arm]), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
	}})
	r.manifests["3.0.1"] = idx
	r.manifests[digest(idx)] = idx
	return r, disk
}

func (r *registry) serve(w http.ResponseWriter, q *http.Request) {
	if q.URL.Path == "/token" {
		if q.URL.Query().Get("scope") != "repository:samaritanark/agent-sandboxes-image:pull" || q.URL.Query().Get("service") != "reg" {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
		return
	}
	if q.Header.Get("Authorization") != "Bearer tok" {
		realm := r.realm
		if realm == "" {
			realm = r.URL + "/token"
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="reg",scope="repository:x:pull"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	const prefix = "/v2/samaritanark/agent-sandboxes-image/"
	p := strings.TrimPrefix(q.URL.Path, prefix)
	switch {
	case strings.HasPrefix(p, "manifests/"):
		b, ok := r.manifests[strings.TrimPrefix(p, "manifests/")]
		if !ok {
			http.NotFound(w, q)
			return
		}
		w.Header().Set("Content-Type", mediaIndex)
		w.Write(b)
	case strings.HasPrefix(p, "blobs/"):
		b, ok := r.blobs[strings.TrimPrefix(p, "blobs/")]
		if !ok {
			http.NotFound(w, q)
			return
		}
		if !r.disks[strings.TrimPrefix(p, "blobs/")] {
			w.Write(b)
			return
		}
		r.pulls++
		if r.tamper { // a well-formed disk, but not the one the manifest names
			b = gz([]byte("a different disk"))
		}
		w.Write(b)
	default:
		http.NotFound(w, q)
	}
}

func (r *registry) ref(t *testing.T, s string) Ref {
	ref, err := ParseRef(strings.TrimPrefix(r.URL, "http://") + "/samaritanark/agent-sandboxes-image" + s)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func accept(context.Context, Ref, string, []byte) error { return nil }

// TestFetch: the index's image for this architecture is found, verified, downloaded with its
// digest checked, and decompressed; a second fetch uses the cache.
func TestFetch(t *testing.T) {
	r, disk := newRegistry(t)
	var verified string
	f := &Fetcher{Insecure: true, Arch: "arm64", Cache: t.TempDir(),
		Verify: func(_ context.Context, _ Ref, d string, bundle []byte) error {
			if string(bundle) != `{"bundle-for":"`+d+`"}` {
				return errors.New("not this manifest's bundle")
			}
			verified = d
			return nil
		}}
	img, err := f.Fetch(context.Background(), r.ref(t, ":3.0.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(img.Path)
	if !bytes.Equal(got, disk) || img.Version != "3.0.1" || img.Digest != verified || r.pulls != 1 {
		t.Errorf("%+v (%d bytes, %d pulls)", img, len(got), r.pulls)
	}
	if _, err := f.Fetch(context.Background(), r.ref(t, ":3.0.1"), nil); err != nil || r.pulls != 1 {
		t.Errorf("not from the cache: %v %d", err, r.pulls)
	}
	if left, _ := filepath.Glob(filepath.Join(f.Cache, ".download-*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

// TestTagNamesVersion: a version's tag answered with another version's image, signed all the same,
// is refused before its disk is downloaded; a tag that names no version is not compared.
func TestTagNamesVersion(t *testing.T) {
	r, _ := newRegistry(t)
	for tag, ok := range map[string]bool{"3.0.1": true, "v3.0.1": true, "3.0.2": false, "v3.0.0": false, "latest": true} {
		r.manifests[tag], r.pulls = r.manifests["3.0.1"], 0
		f := &Fetcher{Insecure: true, Arch: "arm64", Cache: t.TempDir(), Verify: accept}
		if _, err := f.Fetch(context.Background(), r.ref(t, ":"+tag), nil); (err == nil) != ok || !ok && r.pulls != 0 {
			t.Errorf("%s: %v, %d pulls", tag, err, r.pulls)
		}
	}
}

// TestFetchRefuses: no verifier, a verifier that refuses, a tampered disk, a missing
// architecture, a manifest that is not what its digest names, and a token service that is not
// HTTPS; none leaves a disk behind.
func TestFetchRefuses(t *testing.T) {
	r, _ := newRegistry(t)
	ctx := context.Background()
	f := &Fetcher{Insecure: true, Arch: "amd64", Cache: t.TempDir()}
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); !errors.Is(err, ErrNoVerifier) || r.pulls != 0 {
		t.Errorf("no verifier: %v (%d pulls)", err, r.pulls)
	}
	f.Verify = func(context.Context, Ref, string, []byte) error { return errors.New("not signed by the project") }
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "not signed") || r.pulls != 0 {
		t.Errorf("refused: %v", err)
	}
	f.Verify = accept
	r.tamper = true
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("a tampered disk: %v", err)
	}
	if ents, _ := os.ReadDir(f.Cache); len(ents) != 0 {
		t.Errorf("left %v", ents)
	}
	r.tamper = false
	// the signature: missing, not a bundle, or not what its digest names
	pulls := r.pulls
	amd := mustIndexEntry(t, r, "amd64")
	saved := r.manifests[BundleTag(amd)]
	delete(r.manifests, BundleTag(amd))
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "no signature is published") {
		t.Errorf("no bundle: %v", err)
	}
	r.manifests[BundleTag(amd)] = []byte(strings.Replace(string(saved), BundleType+`","layers"`, `application/x-other","layers"`, 1))
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "not a Sigstore bundle") {
		t.Errorf("not a bundle: %v", err)
	}
	var bm manifest
	json.Unmarshal(saved, &bm)
	r.blobs[bm.Layers[0].Digest] = []byte(`{"bundle-for":"something else"}`)
	r.manifests[BundleTag(amd)] = saved
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "does not match its digest") {
		t.Errorf("a changed bundle: %v", err)
	}
	if r.pulls != pulls {
		t.Errorf("a disk was downloaded before its signature was accepted (%d)", r.pulls-pulls)
	}
	f.Arch = "riscv64"
	if _, err := f.Fetch(ctx, r.ref(t, ":3.0.1"), nil); err == nil || !strings.Contains(err.Error(), "no appliance image for") {
		t.Errorf("an unknown architecture: %v", err)
	}
	f.Arch = "amd64"
	var arm manifest
	json.Unmarshal(r.manifests[mustIndexEntry(t, r, "arm64")], &arm)
	arm.ArtifactType = "application/vnd.oci.image.config.v1+json" // a container image's
	r.manifests["wrong"], _ = json.Marshal(arm)
	if _, err := f.Fetch(ctx, r.ref(t, ":wrong"), nil); err == nil || !strings.Contains(err.Error(), "not a sandbox appliance image") {
		t.Errorf("not an appliance: %v", err)
	}
	other := digest([]byte("something else"))
	r.manifests[other] = r.manifests["3.0.1"] // served under a digest it does not have
	if _, err := f.Fetch(ctx, r.ref(t, "@"+other), nil); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("a manifest under the wrong digest: %v", err)
	}
	g := &Fetcher{Arch: "amd64", Cache: t.TempDir(), Verify: accept, Client: r.Client()}
	r.realm = "http://evil.example/token"
	err := g.authenticate(ctx, r.ref(t, ":3.0.1"), `Bearer realm="http://evil.example/token",service="reg"`)
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Errorf("a plain-HTTP token service: %v", err)
	}
	if err := g.authenticate(ctx, r.ref(t, ":3.0.1"), `Basic realm="https://127.0.0.1:1/token"`); err == nil || !strings.Contains(err.Error(), "only anonymous pull") {
		t.Errorf("Basic authentication: %v", err)
	}
}

func TestParseRef(t *testing.T) {
	r, err := ParseRef(DefaultRepository + ":3.0.1")
	if err != nil || r.Registry != "ghcr.io" || r.Repository != "samaritanark/agent-sandboxes-image" || r.Tag != "3.0.1" || r.String() != DefaultRepository+":3.0.1" {
		t.Errorf("%+v %v", r, err)
	}
	d := "sha256:" + strings.Repeat("ab", 32)
	if r, err := ParseRef("localhost:5000/x/y@" + d); err != nil || r.Digest != d || r.Registry != "localhost:5000" || r.String() != "localhost:5000/x/y@"+d {
		t.Errorf("%+v %v", r, err)
	}
	for _, bad := range []string{"agent-sandboxes-image:3", "ghcr.io/x", "ghcr.io/X/y:1", "ghcr.io/x/y:", "ghcr.io/x/y@sha256:12",
		"ghcr.io/x/y:a/b", "-h/x:1", "ghcr.io/../y:1"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSplitParams(t *testing.T) {
	got := splitParams(`realm="https://a/t",service="s",scope="repository:x:pull,push"`)
	if len(got) != 3 || got[2] != `scope="repository:x:pull,push"` {
		t.Errorf("%q", got)
	}
}

// mustIndexEntry is the digest of the index's manifest for arch.
func mustIndexEntry(t *testing.T, r *registry, arch string) string {
	var idx manifest
	json.Unmarshal(r.manifests["3.0.1"], &idx)
	for _, e := range idx.Manifests {
		if e.Platform != nil && e.Platform.Architecture == arch {
			return e.Digest
		}
	}
	t.Fatalf("no %s in the index", arch)
	return ""
}

// TestBundleTag: the tag release.yaml pushes a signature under (${digest/:/-}.sigstore).
func TestBundleTag(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	if got := BundleTag(d); got != "sha256-"+strings.Repeat("ab", 32)+".sigstore" {
		t.Errorf("%s", got)
	}
}
