// Package ocitest serves OCI registries from memory and builds small chalkos images for tests.
package ocitest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/chalkos-dev/chalkos/pkg/clientfile"
	"github.com/chalkos-dev/chalkos/pkg/image/imagetest"
	"github.com/chalkos-dev/chalkos/pkg/ociimage"
	"github.com/chalkos-dev/chalkos/pkg/pki"
	"github.com/chalkos-dev/chalkos/pkg/schema"
)

// Registry serves an empty registry from memory until the test ends and returns its host,
// 127.0.0.1:<port>, which go-containerregistry reaches over plain HTTP as a loopback address.
func Registry(t testing.TB) string {
	return RegistryWith(t, nil)
}

// RegistryWith is Registry that hands each request to intercept first and serves it unless
// intercept handled it and returns true. A nil intercept handles none.
func RegistryWith(t testing.TB, intercept func(w http.ResponseWriter, r *http.Request) bool) string {
	t.Helper()
	return serve(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))), intercept)
}

// serve serves reg until the test ends, handing each request to intercept first, as RegistryWith
// does, and returns its host.
func serve(t testing.TB, reg http.Handler, intercept func(w http.ResponseWriter, r *http.Request) bool) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if intercept == nil || !intercept(w, r) {
			reg.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// ReferrersRegistry is Registry with the OCI referrers API, as distribution 3 serves it. Registry
// serves none, as GHCR does, so a referrer pushed there lives in the sha256-<digest> fallback tag.
func ReferrersRegistry(t testing.TB) string {
	return ReferrersRegistryWith(t, nil)
}

// ReferrersRegistryWith is ReferrersRegistry that hands each request to intercept first, as
// RegistryWith does.
func ReferrersRegistryWith(t testing.TB, intercept func(w http.ResponseWriter, r *http.Request) bool) string {
	t.Helper()
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)), registry.WithReferrersSupport(true))
	return serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/referrers/") {
			reg.ServeHTTP(w, r)
			return
		}
		serveReferrers(w, r, reg)
	}), intercept)
}

// serveReferrers answers a referrers request as the distribution spec says: go-containerregistry's
// registry names each referrer's config media type as its artifact type, and the spec its
// manifest's artifact type, falling back to the config media type when the manifest names none.
func serveReferrers(w http.ResponseWriter, r *http.Request, reg http.Handler) {
	rec := httptest.NewRecorder()
	reg.ServeHTTP(rec, r)
	var idx v1.IndexManifest
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &idx) != nil {
		copyResponse(w, rec)
		return
	}
	repo, _, _ := strings.Cut(r.URL.Path, "/referrers/")
	for i, d := range idx.Manifests {
		get := httptest.NewRequestWithContext(r.Context(), http.MethodGet, repo+"/manifests/"+d.Digest.String(), nil)
		m := httptest.NewRecorder()
		reg.ServeHTTP(m, get)
		var manifest v1.Manifest
		if m.Code == http.StatusOK && json.Unmarshal(m.Body.Bytes(), &manifest) == nil && manifest.ArtifactType != "" {
			idx.Manifests[i].ArtifactType = manifest.ArtifactType
		}
	}
	data, err := json.Marshal(idx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", string(types.OCIImageIndex))
	w.Write(data)
}

// copyResponse writes the recorded response rec to w.
func copyResponse(w http.ResponseWriter, rec *httptest.ResponseRecorder) {
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	w.Write(rec.Body.Bytes())
}

// Registries are a registry with the referrers API and one without, by a name for subtests.
func Registries(t testing.TB) map[string]string {
	t.Helper()
	return map[string]string{"referrers API": ReferrersRegistry(t), "fallback tag": Registry(t)}
}

// RegistryKinds are ReferrersRegistryWith and RegistryWith, by the names Registries gives them,
// for a test that watches the requests of both kinds of registry.
var RegistryKinds = map[string]func(testing.TB, func(http.ResponseWriter, *http.Request) bool) string{
	"referrers API": ReferrersRegistryWith, "fallback tag": RegistryWith,
}

// CountingRegistry is Registry that counts the manifest requests it answers.
func CountingRegistry(t testing.TB) (string, *atomic.Int64) {
	t.Helper()
	var manifests atomic.Int64
	host := RegistryWith(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/manifests/") {
			manifests.Add(1)
		}
		return false
	})
	return host, &manifests
}

// ServedBlobs is Registry that records the digest of each blob it serves.
func ServedBlobs(t testing.TB) (string, *sync.Map) {
	t.Helper()
	var served sync.Map
	host := RegistryWith(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if _, digest, ok := strings.Cut(r.URL.Path, "/blobs/"); ok && r.Method == http.MethodGet {
			served.Store(digest, true)
		}
		return false
	})
	return host, &served
}

// CA is a new CA for a test's registries and their clients.
func CA(t testing.TB) pki.CertKey {
	t.Helper()
	ca, err := pki.NewCA("ocitest CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// ClientCertificate is a new client certificate of ca.
func ClientCertificate(t testing.TB, ca pki.CertKey) *tls.Certificate {
	t.Helper()
	return leaf(t, ca, pki.Leaf{CommonName: "ocitest client", Client: true})
}

// leaf is a new certificate of ca as TLS presents it.
func leaf(t testing.TB, ca pki.CertKey, l pki.Leaf) *tls.Certificate {
	t.Helper()
	ck, err := pki.IssueLeaf(ca, l, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(ck.Certificate), []byte(ck.Key))
	if err != nil {
		t.Fatal(err)
	}
	return &cert
}

// ClusterCAFiles is a new cluster CA of the cluster lab, which TLSRegistry takes, with its
// certificate as PEM in dir/cluster-ca.pem and an admin client file of it, as chalkctl client new
// writes one, in dir/admin.json. It returns the CA and the paths of the two files.
func ClusterCAFiles(t testing.TB, dir string) (ca pki.CertKey, caFile, clientFile string) {
	t.Helper()
	ca, err := pki.NewClusterCA("lab", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := clientfile.New("admin", pki.RoleAdmin, ca, ca.Certificate, "lab", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	caFile, clientFile = filepath.Join(dir, "cluster-ca.pem"), filepath.Join(dir, "admin.json")
	if err := os.WriteFile(caFile, []byte(ca.Certificate), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return ca, caFile, clientFile
}

// TLSRegistry serves the registry at host, as Registry returns it, over TLS with a certificate of
// ca for 127.0.0.1 and ::1, and answers only a client that presents a certificate ca issued, as
// the chalkos-k8s cluster registry does. It returns its own host, the pool of ca that verifies it,
// and the common names of the client certificates it served, as keys.
func TLSRegistry(t testing.TB, ca pki.CertKey, host string) (string, *x509.CertPool, *sync.Map) {
	t.Helper()
	return TLSRegistryOn(t, ca, host, "127.0.0.1:0")
}

// TLSRegistryOn is TLSRegistry listening on the address listen, such as [::1]:0 for a host of an
// IPv6 literal, [::1]:<port>. It skips the test when it cannot listen there.
func TLSRegistryOn(t testing.TB, ca pki.CertKey, host, listen string) (string, *x509.CertPool, *sync.Map) {
	t.Helper()
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Skipf("listen on %s: %v", listen, err)
	}
	pool, err := pki.BundlePool(ca.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	var clients sync.Map
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: host})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clients.Store(r.TLS.PeerCertificates[0].Subject.CommonName, true)
		proxy.ServeHTTP(w, r)
	}))
	srv.Listener.Close()
	srv.Listener = l
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leaf(t, ca, pki.Leaf{CommonName: "ocitest registry", IPs: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, Server: true})},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://"), pool, &clients
}

// Header is the header of a small test image, built fresh so a test may change its copy.
func Header() ociimage.Header {
	return ociimage.Header{ImageID: "chalkos", RootHash: strings.Repeat("ab", 32), Architecture: "x86-64", Platform: "metal"}
}

// Metadata is a metadata.json of the image name describing the header's image, as an image's
// build writes one.
func Metadata(imageName string, h ociimage.Header) []byte {
	data, err := json.Marshal(schema.Metadata{ID: h.ImageID, Name: imageName, Platform: h.Platform, RootHash: h.RootHash, Revision: h.Revision, Tag: h.Tag})
	if err != nil {
		panic(err)
	}
	return data
}

// Contract is a small contract whose metadata.json describes Header's image, built fresh so a
// test may change its copy.
func Contract() ociimage.Contract {
	return ociimage.Contract{
		Metadata:    Metadata("node-metal", Header()),
		Schemas:     map[string][]byte{"a.json": []byte("{}")},
		Definitions: map[string][]byte{"00-esp.conf": []byte("esp")},
	}
}

// Image is a chalkos image of the header and the contract whose store, hash tree, UKI and boot
// loader are a few bytes each.
func Image(t testing.TB, h ociimage.Header, c ociimage.Contract) v1.Image {
	t.Helper()
	contract, err := c.Tar()
	if err != nil {
		t.Fatal(err)
	}
	img, err := ociimage.Build(h, nil,
		ociimage.BytesBlob(ociimage.StoreType, []byte("store")),
		ociimage.BytesBlob(ociimage.HashTreeType, []byte("hash tree")),
		ociimage.BytesBlob(ociimage.UKIType, []byte("uki")),
		ociimage.BytesBlob(ociimage.BootLoaderType, []byte("boot loader")),
		ociimage.BytesBlob(ociimage.ContractType, contract))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// Manifests is ociimage.NewManifests of root and its referrers; an error fails the test.
func Manifests(t testing.TB, root v1.Image, referrers ...v1.Image) *ociimage.Manifests {
	t.Helper()
	ms, err := ociimage.NewManifests(context.Background(), root, referrers...)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// DiskImage is the node image node-metal of a small image directory, as imagetest writes one with
// the repart definitions of a whole system region, so that a pull can lay out its disk.
func DiskImage(t testing.TB) *ociimage.Manifests {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node-metal")
	imagetest.WriteDir(t, dir, imagetest.Image{Name: "node-metal", Platform: "metal", Seed: "a"})
	imagetest.WriteDefinitions(t, dir)
	img, closeImage, err := ociimage.FromDirectory(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeImage() })
	return Manifests(t, img)
}

// FormatImage is a small image of one supported format, for the tests every format must pass.
type FormatImage struct {
	Format ociimage.Format
	// Platform is the platform the image's header names.
	Platform string
	Image    *ociimage.Manifests
}

// FormatImages are one small image of each supported format. Adding a format to
// ociimage.Formats means adding its row here; TestFormatImagesCoverFormats fails until then.
func FormatImages(t testing.TB) []FormatImage {
	t.Helper()
	return []FormatImage{
		{Format: ociimage.DiskFormat, Platform: "metal", Image: DiskImage(t)},
		{Format: ociimage.ContainerFormat, Platform: "container", Image: ContainerImage(t, strings.Repeat("cd", 32))},
	}
}

// DescriptorOf is the descriptor of img's manifest, as a contract artifact names its subject.
func DescriptorOf(t testing.TB, img v1.Image) v1.Descriptor {
	t.Helper()
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	size, err := img.Size()
	if err != nil {
		t.Fatal(err)
	}
	mt, err := img.MediaType()
	if err != nil {
		t.Fatal(err)
	}
	return v1.Descriptor{MediaType: mt, Digest: d, Size: size}
}

// Plain is a small OCI container image, new on each call, that names no chalkos image.
func Plain(t testing.TB) v1.Image {
	t.Helper()
	img, err := random.Image(64, 2)
	if err != nil {
		t.Fatal(err)
	}
	return mutate.ConfigMediaType(mutate.MediaType(img, types.OCIManifestSchema1), types.OCIConfigJSON)
}

// Runnable is a Plain image whose manifest names the container format, the image name and root
// hash, and the digest of contract's layer, as the container format's root manifest does.
func Runnable(t testing.TB, imageName, rootHash string, contract ociimage.Contract) v1.Image {
	t.Helper()
	return mutate.Annotations(Plain(t), map[string]string{
		ociimage.FormatAnnotation:   ociimage.ContainerFormat.Name(),
		ociimage.ContractAnnotation: ContractLayer(t, contract).Digest.String(),
		ociimage.NameAnnotation:     imageName,
		ociimage.RootHashAnnotation: rootHash,
	}).(v1.Image)
}

// ContractLayer is the contract layer of c, as an image's build writes it.
func ContractLayer(t testing.TB, c ociimage.Contract) ociimage.Blob {
	t.Helper()
	data, err := c.Tar()
	if err != nil {
		t.Fatal(err)
	}
	return ociimage.BytesBlob(ociimage.ContractType, data)
}

// ContainerHeader is the header of a container image of the root hash.
func ContainerHeader(rootHash string) ociimage.Header {
	return ociimage.Header{ImageID: "chalkos", RootHash: rootHash, Architecture: "x86-64", Platform: "container"}
}

// ContainerContract is the contract of the container image lab-container of the root hash:
// metadata.json and one schema, no repart definitions.
func ContainerContract(rootHash string) ociimage.Contract {
	return ociimage.Contract{
		Metadata: Metadata("lab-container", ContainerHeader(rootHash)),
		Schemas:  map[string][]byte{"a.json": []byte("{}")},
	}
}

// ContractArtifactOf is the contract artifact of the header and the contract, referring to
// subject.
func ContractArtifactOf(t testing.TB, h ociimage.Header, c ociimage.Contract, subject v1.Image) v1.Image {
	t.Helper()
	img, err := ociimage.BuildContract(h, nil, ContractLayer(t, c), DescriptorOf(t, subject))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// ContractArtifact is the contract artifact of ContainerContract(rootHash), referring to subject.
func ContractArtifact(t testing.TB, rootHash string, subject v1.Image) v1.Image {
	t.Helper()
	return ContractArtifactOf(t, ContainerHeader(rootHash), ContainerContract(rootHash), subject)
}

// ContainerImage is a small container image of the root hash: a Runnable that pins
// ContainerContract(rootHash), and its ContractArtifact.
func ContainerImage(t testing.TB, rootHash string) *ociimage.Manifests {
	t.Helper()
	runnable := Runnable(t, "lab-container", rootHash, ContainerContract(rootHash))
	return Manifests(t, runnable, ContractArtifact(t, rootHash, runnable))
}

// Layout writes the OCI layout of the image directory in to out, as chalkbuild oci does, and
// returns its manifest's digest.
func Layout(t testing.TB, in, out string) v1.Hash {
	t.Helper()
	img, closeImage, err := ociimage.FromDirectory(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	d, err := ociimage.WriteLayout(context.Background(), Manifests(t, img), out)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ReadLayout is ociimage.ReadLayout of dir; an error fails the test.
func ReadLayout(t testing.TB, dir string) *ociimage.Manifests {
	t.Helper()
	ms, err := ociimage.ReadLayout(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// PushDirectory pushes the image of the image directory dir to ref, as chalkbuild oci and push
// do, and returns the reference of its manifest by digest.
func PushDirectory(t testing.TB, dir, ref string) string {
	t.Helper()
	img, closeImage, err := ociimage.FromDirectory(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	return Push(t, img, ref)
}

// Source is ociimage.KeychainSource of ref.
func Source(t testing.TB, ref string) ociimage.Source {
	t.Helper()
	src, err := ociimage.KeychainSource(ref)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// Push pushes img to ref with go-containerregistry alone and returns the reference of its
// manifest by digest. It checks nothing, so a test can push a tampered or foreign image.
func Push(t testing.TB, img v1.Image, ref string) string {
	t.Helper()
	return PushImages(t, ref, img)[0]
}

// PushImages pushes root and its referrers to ref with go-containerregistry alone, each by
// digest, then tags root if ref names a tag, and returns their references by digest. It checks
// nothing, so a test can push what ociimage.Push refuses, such as a second contract.
func PushImages(t testing.TB, ref string, root v1.Image, referrers ...v1.Image) []string {
	t.Helper()
	r, err := ociimage.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	dest, opts, err := ociimage.Remote(r, Source(t, ref))
	if err != nil {
		t.Fatal(err)
	}
	var pinned []string
	for _, img := range append([]v1.Image{root}, referrers...) {
		d, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(dest.Context().Digest(d.String()), img, opts...); err != nil {
			t.Fatal(err)
		}
		pinned = append(pinned, r.Context().Digest(d.String()).String())
	}
	if _, ok := r.(name.Tag); ok {
		if err := remote.Write(dest, root, opts...); err != nil {
			t.Fatal(err)
		}
	}
	return pinned
}

// PushManifests pushes every manifest of ms to ref, as PushImages does.
func PushManifests(t testing.TB, ms *ociimage.Manifests, ref string) []string {
	t.Helper()
	return PushImages(t, ref, ms.Root, ms.Referrers...)
}

// AuthRegistry is Registry that answers only requests with the user and the password, as a
// private registry does, and asks for them with a Basic challenge otherwise. It gives the test a
// docker config holding them, through DOCKER_CONFIG, so that Push and Read authenticate with the
// default keychain as chalkbuild and chalkctl do; the test must not run in parallel.
func AuthRegistry(t testing.TB, user, password string) string {
	t.Helper()
	host := RegistryWith(t, func(w http.ResponseWriter, r *http.Request) bool {
		if u, p, ok := r.BasicAuth(); ok && u == user && p == password {
			return false
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="ocitest"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"errors": [{"code": "UNAUTHORIZED", "message": "authentication required"}]}`)
		return true
	})
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"auths": {"`+host+`": {"auth": "`+auth+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	return host
}
