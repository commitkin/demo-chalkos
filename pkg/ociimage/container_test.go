package ociimage_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/chalkos-dev/chalkos/pkg/ociimage"
	"github.com/chalkos-dev/chalkos/pkg/ociimage/ocitest"
)

// A contract artifact names its subject and artifact type, its header is the container's, and its
// one layer is the contract; ReadHeader, the disk format's, refuses it.
func TestBuildContract(t *testing.T) {
	root := strings.Repeat("cd", 32)
	runnable := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(root))
	img := ocitest.ContractArtifact(t, root, runnable)
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.ArtifactType != ociimage.ContractArtifactType || m.Subject == nil || m.Subject.Digest != ocitest.DescriptorOf(t, runnable).Digest || len(m.Layers) != 1 {
		t.Errorf("manifest = %+v", m)
	}
	if h, err := ociimage.ReadContractHeader(img); err != nil || h != ocitest.ContainerHeader(root) {
		t.Errorf("ReadContractHeader = %+v, %v", h, err)
	}
	if _, err := ociimage.ReadHeader(img); err == nil {
		t.Error("ReadHeader read a contract artifact as a node image")
	}
}

// A container image's contract has no repart definitions and reads; the disk format refuses an
// image whose contract has none.
func TestContractWithoutDefinitions(t *testing.T) {
	dir := t.TempDir()
	c := ocitest.ContainerContract(strings.Repeat("cd", 32))
	for name, data := range c.Files() {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ociimage.ReadContractDir(dir); err != nil {
		t.Errorf("ReadContractDir(container) = %v", err)
	}
	disk := ocitest.Contract()
	disk.Definitions = nil
	if _, err := ociimage.NewManifests(context.Background(), ocitest.Image(t, ocitest.Header(), disk)); err == nil ||
		!strings.Contains(err.Error(), "the contract has no repart.d/*.conf") {
		t.Errorf("NewManifests(disk without definitions) = %v", err)
	}
}

// Read follows the runnable manifest's pin to its contract: on both kinds of registry, a second
// contract of the same image, pushed before it, changes nothing.
func TestReadFollowsThePinnedContract(t *testing.T) {
	root := strings.Repeat("cd", 32)
	forged := ocitest.ContainerContract(root)
	forged.Schemas = map[string][]byte{"forged.json": []byte("{}")}
	for kind, host := range ocitest.Registries(t) {
		t.Run(kind, func(t *testing.T) {
			runnable := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(root))
			pinned := ocitest.ContractArtifact(t, root, runnable)
			refs := ocitest.PushImages(t, host+"/x/lab:v1", runnable, ocitest.ContractArtifactOf(t, ocitest.ContainerHeader(root), forged, runnable), pinned)
			a, err := ociimage.Read(context.Background(), host+"/x/lab:v1", nil)
			if err != nil {
				t.Fatal(err)
			}
			if a.ContractReference != refs[2] || !reflect.DeepEqual(a.Contract.Files(), ocitest.ContainerContract(root).Files()) {
				t.Errorf("Read = the contract %s of %v; want %s", a.ContractReference, a.Contract.Files(), refs[2])
			}
		})
	}
}

// Read refuses a container image whose pinned contract is missing or describes another image, a
// runnable manifest that pins no contract, and a contract named by its own digest, on both kinds
// of registry.
func TestReadContainerImageRefuses(t *testing.T) {
	root, other := strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	for kind, host := range ocitest.Registries(t) {
		t.Run(kind, func(t *testing.T) {
			bare := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(root))
			ocitest.PushImages(t, host+"/x/bare:v1", bare)
			unpinned := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(root))
			ocitest.PushImages(t, host+"/x/unpinned:v1", unpinned, ocitest.ContractArtifact(t, other, unpinned))
			stranger := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(other))
			ocitest.PushImages(t, host+"/x/stranger:v1", stranger, ocitest.ContractArtifact(t, other, stranger))
			renamed := ocitest.Runnable(t, "other", root, ocitest.ContainerContract(root))
			ocitest.PushImages(t, host+"/x/renamed:v1", renamed, ocitest.ContractArtifact(t, root, renamed))
			nopin := mutate.Annotations(ocitest.Plain(t), map[string]string{
				ociimage.FormatAnnotation: "container", ociimage.NameAnnotation: "lab-container", ociimage.RootHashAnnotation: root,
			}).(v1.Image)
			ocitest.PushImages(t, host+"/x/nopin:v1", nopin)
			contractRef := ocitest.PushManifests(t, ocitest.ContainerImage(t, root), host+"/x/whole:v1")[1]
			for ref, want := range map[string]string{
				host + "/x/bare:v1":     "no chalkos referrer: no referrer of the artifact type application/vnd.chalkos.image.contract.v1 holds the contract layer sha256:",
				host + "/x/unpinned:v1": "no chalkos referrer",
				host + "/x/stranger:v1": "its header names the root hash efefefef",
				host + "/x/renamed:v1":  `its metadata.json names the image "lab-container", but the runnable manifest's dev.chalkos.image.name names "other"`,
				host + "/x/nopin:v1":    `its manifest's dev.chalkos.image.contract is "", which pins no contract layer`,
				contractRef:             `of the artifact type "application/vnd.chalkos.image.contract.v1" and the config media type "application/vnd.chalkos.image.header.v1+json", is the image of no supported format`,
			} {
				if _, err := ociimage.Read(context.Background(), ref, nil); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("Read(%s) = %v, want %q", ref, err, want)
				}
			}
		})
	}
}

// A referrer that holds the pinned contract layer but does not describe the image, pushed first,
// does not hide a valid one.
func TestReadPassesOverAnInvalidPinnedReferrer(t *testing.T) {
	root, other := strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	for kind, host := range ocitest.Registries(t) {
		t.Run(kind, func(t *testing.T) {
			runnable := ocitest.Runnable(t, "lab-container", root, ocitest.ContainerContract(root))
			invalid := ocitest.ContractArtifactOf(t, ocitest.ContainerHeader(other), ocitest.ContainerContract(root), runnable)
			refs := ocitest.PushImages(t, host+"/x/lab:v1", runnable, invalid, ocitest.ContractArtifact(t, root, runnable))
			if a, err := ociimage.Read(context.Background(), host+"/x/lab:v1", nil); err != nil || a.ContractReference != refs[2] {
				t.Errorf("Read = %+v, %v; want the contract %s", a, err, refs[2])
			}
		})
	}
}

// A push whose fallback index update failed after the contract's upload is retried: the retry
// finds the contract's manifest there, which go-containerregistry then does not index, so Push
// adds it to the sha256-<digest> index itself before it tags the runnable image.
func TestPushRepairsTheFallbackIndex(t *testing.T) {
	ms := ocitest.ContainerImage(t, strings.Repeat("cd", 32))
	descs, err := ms.Descriptors()
	if err != nil {
		t.Fatal(err)
	}
	var failed atomic.Bool
	host := ocitest.RegistryWith(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifests/sha256-"+descs[0].Digest.Hex) && failed.CompareAndSwap(false, true) {
			http.Error(w, `{"errors": [{"code": "DENIED", "message": "not now"}]}`, http.StatusForbidden)
			return true
		}
		return false
	})
	ref := host + "/x/lab:v1"
	if _, err := ociimage.Push(context.Background(), ms, ref, ocitest.Source(t, ref)); err == nil {
		t.Fatal("the first push succeeded, though its fallback index update failed")
	}
	if _, err := ociimage.Push(context.Background(), ms, ref, ocitest.Source(t, ref)); err != nil {
		t.Fatal(err)
	}
	a, err := ociimage.Read(context.Background(), ref, nil)
	if err != nil || a.ContractReference != host+"/x/lab@"+descs[1].Digest.String() {
		t.Errorf("Read = %+v, %v", a, err)
	}
}

// A mirror that serves the runnable image but not its referrer is passed over for the registry.
func TestReadPassesOverAMirrorWithoutTheReferrer(t *testing.T) {
	host, mirror := ocitest.Registry(t), ocitest.Registry(t)
	ms := ocitest.ContainerImage(t, strings.Repeat("cd", 32))
	pinned := ocitest.PushManifests(t, ms, host+"/x/lab:v1")
	ocitest.PushImages(t, mirror+"/x/lab:v1", ms.Root)
	a, err := ociimage.Read(context.Background(), host+"/x/lab:v1", []ociimage.Source{
		{Endpoint: "http://" + mirror, Auth: authn.Anonymous, Insecure: true},
		{Auth: authn.Anonymous, Insecure: true},
	})
	if err != nil || a.Reference != pinned[0] {
		t.Errorf("Read = %+v, %v", a, err)
	}
}
