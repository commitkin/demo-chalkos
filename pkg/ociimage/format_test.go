package ociimage_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"

	"github.com/chalkos-dev/chalkos/pkg/ociimage"
	"github.com/chalkos-dev/chalkos/pkg/ociimage/ocitest"
)

// Every supported format has a row in ocitest.FormatImages, which the tests every format must
// pass iterate; a format added to ociimage.Formats without one fails here.
func TestFormatImagesCoverFormats(t *testing.T) {
	rows := map[ociimage.Format]bool{}
	for _, fi := range ocitest.FormatImages(t) {
		rows[fi.Format] = true
	}
	for _, f := range ociimage.Formats {
		if !rows[f] {
			t.Errorf("ocitest.FormatImages has no image of the %s format", f.Name())
		}
	}
	if len(rows) != len(ociimage.Formats) {
		t.Errorf("ocitest.FormatImages has images of %d formats; ociimage.Formats lists %d", len(rows), len(ociimage.Formats))
	}
}

// Exactly one format stores each platform: the format that names it, and the disk format each
// platform no format names, a flavor's own platform included.
func TestEveryPlatformHasOneFormat(t *testing.T) {
	want := map[string]ociimage.Format{"metal": ociimage.DiskFormat, "kvm": ociimage.DiskFormat, "a-flavors-own": ociimage.DiskFormat}
	for _, f := range ociimage.Formats {
		for _, platform := range f.Platforms() {
			if other, ok := want[platform]; ok && other != ociimage.DiskFormat {
				t.Errorf("the %s and %s formats both name the platform %s", other.Name(), f.Name(), platform)
			}
			want[platform] = f
		}
	}
	for platform, f := range want {
		if got, err := ociimage.FormatOfPlatform(platform); err != nil || got != f {
			t.Errorf("FormatOfPlatform(%s) = %v, %v; want the %s format", platform, got, err, f.Name())
		}
	}
	if f, err := ociimage.FormatOfPlatform(""); err == nil {
		t.Errorf("FormatOfPlatform of no platform = the %s format", f.Name())
	}
}

// Each format owns its images' root manifests and no other format owns them; NewManifests
// resolves each image through its format.
func TestFormatOf(t *testing.T) {
	images := ocitest.FormatImages(t)
	for _, fi := range images {
		t.Run(fi.Format.Name(), func(t *testing.T) {
			m, err := fi.Image.Root.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			if f, err := ociimage.FormatOf(m); err != nil || f != fi.Format {
				t.Errorf("FormatOf = %v, %v; want the %s format", f, err, fi.Format.Name())
			}
			for _, other := range images {
				if other.Format != fi.Format && other.Format.Owns(m) {
					t.Errorf("the %s format owns an image of the %s format", other.Format.Name(), fi.Format.Name())
				}
			}
			if fi.Image.Format != fi.Format || fi.Image.Header.Platform != fi.Platform {
				t.Errorf("NewManifests = an image of the %s format on %s", fi.Image.Format.Name(), fi.Image.Header.Platform)
			}
		})
	}
}

// FormatOf refuses a plain image with ErrNotChalkos and a chalkos manifest of no format without
// it, and both errors name every supported format.
func TestFormatOfRefuses(t *testing.T) {
	plain, err := random.Image(16, 1)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := plain.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	future := &v1.Manifest{SchemaVersion: 2, ArtifactType: "application/vnd.chalkos.image.v2"}
	for name, c := range map[string]struct {
		m          *v1.Manifest
		notChalkos bool
		want       string
	}{
		"plain":  {pm, true, "it is no chalkos image: its manifest names no chalkos artifact type or dev.chalkos.image.format annotation"},
		"future": {future, false, `of the artifact type "application/vnd.chalkos.image.v2"`},
	} {
		_, err := ociimage.FormatOf(c.m)
		if err == nil || errors.Is(err, ociimage.ErrNotChalkos) != c.notChalkos || !strings.Contains(err.Error(), c.want) {
			t.Errorf("FormatOf(%s) = %v, want %q", name, err, c.want)
			continue
		}
		for _, f := range ociimage.Formats {
			if !strings.Contains(err.Error(), f.Name()+" ("+f.Describe()+")") {
				t.Errorf("FormatOf(%s) = %v, which does not name the %s format", name, err, f.Name())
			}
		}
	}
}

// A KubeVirt containerDisk names the image its disk holds by the annotations a container image's
// runnable manifest carries, but no format: FormatOf takes it for a plain image.
func TestFormatOfAContainerDisk(t *testing.T) {
	disk := ocitest.Plain(t)
	disk = mutate.Annotations(disk, map[string]string{
		ociimage.NameAnnotation: "node-kvm", ociimage.RootHashAnnotation: strings.Repeat("cd", 32),
	}).(v1.Image)
	m, err := disk.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if f, err := ociimage.FormatOf(m); !errors.Is(err, ociimage.ErrNotChalkos) {
		t.Errorf("FormatOf(containerDisk) = %v, %v; want ErrNotChalkos", f, err)
	}
}

// Resolve refuses an image whose header names a platform its format does not store.
func TestResolveRefusesAnotherFormatsPlatform(t *testing.T) {
	h := ocitest.Header()
	h.Platform = "container"
	c := ocitest.Contract()
	c.Metadata = ocitest.Metadata("node-metal", h)
	_, err := ociimage.NewManifests(context.Background(), ocitest.Image(t, h, c))
	if err == nil || !strings.Contains(err.Error(), "it is an image of the disk format, but its header names the platform container") {
		t.Errorf("NewManifests = %v", err)
	}
	kvm := ocitest.ContainerHeader(strings.Repeat("cd", 32))
	kvm.Platform = "kvm"
	contract := ocitest.ContainerContract(kvm.RootHash)
	contract.Metadata = ocitest.Metadata("lab-container", kvm)
	runnable := ocitest.Runnable(t, "lab-container", kvm.RootHash, contract)
	data, err := contract.Tar()
	if err != nil {
		t.Fatal(err)
	}
	cimg, err := ociimage.BuildContract(kvm, nil, ociimage.BytesBlob(ociimage.ContractType, data), ocitest.DescriptorOf(t, runnable))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ociimage.NewManifests(context.Background(), runnable, cimg); err == nil ||
		!strings.Contains(err.Error(), "it is an image of the container format, but its header names the platform kvm, whose images the disk format stores") {
		t.Errorf("NewManifests(container on kvm) = %v", err)
	}
}

// Read of each format's image, pushed by tag, on registries with and without the referrers API,
// resolves it through its format: the root's reference, the contract's, the header.
func TestReadEveryFormat(t *testing.T) {
	for kind, host := range ocitest.Registries(t) {
		for _, fi := range ocitest.FormatImages(t) {
			t.Run(kind+"/"+fi.Format.Name(), func(t *testing.T) {
				ref := host + "/x/" + fi.Format.Name() + ":v1"
				pinned := ocitest.PushManifests(t, fi.Image, ref)
				a, err := ociimage.Read(context.Background(), ref, nil)
				if err != nil {
					t.Fatal(err)
				}
				wantContract := ""
				if len(pinned) > 1 {
					wantContract = pinned[1]
				}
				if a.Format != fi.Format || a.Reference != pinned[0] || a.ContractReference != wantContract || a.Header != fi.Image.Header {
					t.Errorf("Read = the %s format, %s, %q, %+v", a.Format.Name(), a.Reference, a.ContractReference, a.Header)
				}
			})
		}
	}
}

// Every format's image writes a layout that reads back as the same image of that format, its
// root first in index.json.
func TestLayoutEveryFormat(t *testing.T) {
	for _, fi := range ocitest.FormatImages(t) {
		t.Run(fi.Format.Name(), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "oci")
			root, err := ociimage.WriteLayout(context.Background(), fi.Image, out)
			if err != nil {
				t.Fatal(err)
			}
			ms, err := ociimage.ReadLayout(context.Background(), out)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := fi.Image.Descriptors()
			got, _ := ms.Descriptors()
			if ms.Format != fi.Format || root != want[0].Digest || !reflect.DeepEqual(got, want) {
				t.Errorf("ReadLayout = the %s format, %v; want %v", ms.Format.Name(), got, want)
			}
		})
	}
}

// Push writes each manifest by digest, the root first, and the tag last. A registry without the
// referrers API gets each referrer's fallback tag right after it; one with it gets none.
func TestPushEveryFormat(t *testing.T) {
	for kind, registryWith := range ocitest.RegistryKinds {
		for _, fi := range ocitest.FormatImages(t) {
			t.Run(kind+"/"+fi.Format.Name(), func(t *testing.T) {
				var mu sync.Mutex
				var puts []string
				host := registryWith(t, func(_ http.ResponseWriter, r *http.Request) bool {
					if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/") {
						mu.Lock()
						puts = append(puts, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
						mu.Unlock()
					}
					return false
				})
				ref := host + "/x/" + fi.Format.Name() + ":v1"
				pinned, err := ociimage.Push(context.Background(), fi.Image, ref, ocitest.Source(t, ref))
				if err != nil {
					t.Fatal(err)
				}
				descs, _ := fi.Image.Descriptors()
				want := []string{descs[0].Digest.String()}
				for _, d := range descs[1:] {
					want = append(want, d.Digest.String())
					if kind == "fallback tag" {
						want = append(want, "sha256-"+descs[0].Digest.Hex)
					}
				}
				want = append(want, "v1")
				mu.Lock()
				defer mu.Unlock()
				if !slices.Equal(puts, want) || pinned != host+"/x/"+fi.Format.Name()+"@"+descs[0].Digest.String() {
					t.Errorf("Push = %s with the manifest PUTs %v; want %v", pinned, puts, want)
				}
			})
		}
	}
}

// ReadLayout refuses a layout whose index.json lists other manifests than the image's format
// names, in another order or with one more.
func TestReadLayoutRefusesOtherEntries(t *testing.T) {
	for _, fi := range ocitest.FormatImages(t) {
		t.Run(fi.Format.Name(), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "oci")
			if _, err := ociimage.WriteLayout(context.Background(), fi.Image, out); err != nil {
				t.Fatal(err)
			}
			p, err := layout.FromPath(out)
			if err != nil {
				t.Fatal(err)
			}
			extra, err := random.Image(16, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.AppendImage(extra); err != nil {
				t.Fatal(err)
			}
			descs, _ := fi.Image.Descriptors()
			want := fmt.Sprintf("names %d manifests in its index.json", len(descs)+1)
			if _, err := ociimage.ReadLayout(context.Background(), out); err == nil || !strings.Contains(err.Error(), want) ||
				!strings.Contains(err.Error(), fmt.Sprintf("an image of the %s format names %d", fi.Format.Name(), len(descs))) {
				t.Errorf("ReadLayout = %v, want %q", err, want)
			}
		})
	}
}

// A manifest may list one layer twice, as an image whose two layers have the same content does:
// FillLayout writes and checks its blob once and keeps both entries in the manifest.
func TestFillLayoutWritesARepeatedLayerOnce(t *testing.T) {
	plain := ocitest.Plain(t)
	layers, err := plain.Layers()
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(plain, layers[0])
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if _, err := ociimage.FillLayout(context.Background(), &ociimage.Manifests{Format: ociimage.ContainerFormat, Root: img}, tmp); err != nil {
		t.Fatal(err)
	}
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Layers) != 3 || m.Layers[0].Digest != m.Layers[2].Digest {
		t.Errorf("the manifest lists %v", m.Layers)
	}
}
