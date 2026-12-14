package ociimage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/chalkos-dev/chalkos/pkg/schema"
)

// Format is one way of storing a chalkos image as OCI manifests: which manifest a reference
// names, which manifests refer to it, how they bind, and which platforms' images it stores.
// The functions of this package that read and write images reach the image's format through
// FormatOf, FormatOfPlatform, Resolve and NewManifests. Formats lists the supported ones. Adding
// one means implementing Format, adding it to Formats, and adding its rows to
// ocitest.FormatImages and imagepull's formats, whose tests fail until they are there.
type Format interface {
	// Name names the format in messages: disk or container.
	Name() string
	// Describe says what an image of the format is, for the errors that list the formats.
	Describe() string
	// Platforms are the platforms whose images the format stores, which no other format may
	// name. The default format, which stores every platform no format names, names none; see
	// FormatOfPlatform.
	Platforms() []string
	// Owns reports whether m is the root manifest of an image of the format: the manifest a
	// reference and a tag name. No two formats own one manifest.
	Owns(m *v1.Manifest) bool
	// Resolve reads the image whose root manifest is root from s: the manifests that refer to
	// root, checked for how they bind to it, and the image's header and contract. Resolve, the
	// function, calls it and checks the header's platform against the format.
	Resolve(ctx context.Context, s Store, root v1.Image) (*Manifests, error)
}

// Formats are the supported formats, in the order errors list them.
var Formats = []Format{DiskFormat, ContainerFormat}

// Manifests is a chalkos image as its format stores it: the root manifest, which references and
// tags name, and the manifests that refer to it, with the image's header and contract.
type Manifests struct {
	Format Format
	// Root is the manifest a reference names.
	Root v1.Image
	// Referrers refer to Root through their subject, in the order they are written after it;
	// none in the disk format.
	Referrers []v1.Image
	Header    Header
	Contract  Contract
	Metadata  schema.Metadata
	// ContractManifest is the manifest whose layer holds the contract: Root in the disk format,
	// the contract referrer in the container format.
	ContractManifest v1.Image
	// ContractDigest is the digest of the contract layer, which the container format's root
	// manifest pins.
	ContractDigest v1.Hash
}

// All are the image's manifests in the order they are written: Root, then the referrers.
func (ms *Manifests) All() []v1.Image {
	return append([]v1.Image{ms.Root}, ms.Referrers...)
}

// Descriptors are the descriptors of All, as an OCI layout's index.json names them: each with its
// manifest's media type, digest, size and artifact type.
func (ms *Manifests) Descriptors() ([]v1.Descriptor, error) {
	var out []v1.Descriptor
	for _, img := range ms.All() {
		d, err := descriptorOf(img)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// descriptorOf is the descriptor of img's manifest, with its artifact type.
func descriptorOf(img v1.Image) (v1.Descriptor, error) {
	raw, err := img.RawManifest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	m, err := img.Manifest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	mt, err := img.MediaType()
	if err != nil {
		return v1.Descriptor{}, err
	}
	d, size, err := v1.SHA256(bytes.NewReader(raw))
	if err != nil {
		return v1.Descriptor{}, err
	}
	return v1.Descriptor{MediaType: mt, Size: size, Digest: d, ArtifactType: m.ArtifactType}, nil
}

// Store is where Resolve finds an image's manifests: a registry as a source serves it, an OCI
// image layout, or the images NewManifests is given.
type Store interface {
	// Image is the manifest of the digest, checked against it.
	Image(ctx context.Context, digest v1.Hash) (v1.Image, error)
	// Referrers are the descriptors of the manifests of the artifact type whose subject is the
	// manifest of the digest.
	Referrers(ctx context.Context, digest v1.Hash, artifactType string) ([]v1.Descriptor, error)
}

// ErrNotChalkos is the error of a manifest that names no chalkos image format: no chalkos artifact
// type or config media type, and no format annotation. A KubeVirt containerDisk, whose annotations
// name the image its disk holds, is one. A caller that handles other images too, such as a copy of
// a cluster's images, may take such a manifest for a plain image.
var ErrNotChalkos = errors.New("it is no chalkos image")

// chalkosMediaTypePrefix is the prefix of a chalkos manifest's artifact type or config media type.
const chalkosMediaTypePrefix = "application/vnd.chalkos."

// FormatOf is the format whose root manifest m is. A manifest that names nothing of chalkos
// fails with ErrNotChalkos. One that does but is no supported format's root manifest, such as a
// container image's contract named by its own digest or a newer format, fails naming its
// artifact type. Both errors name the supported formats.
func FormatOf(m *v1.Manifest) (Format, error) {
	var owners []Format
	for _, f := range Formats {
		if f.Owns(m) {
			owners = append(owners, f)
		}
	}
	switch {
	case len(owners) == 1:
		return owners[0], nil
	case len(owners) > 1:
		return nil, fmt.Errorf("the %s and %s formats both own its manifest", owners[0].Name(), owners[1].Name())
	case !namesChalkos(m):
		return nil, fmt.Errorf("%w: its manifest names no chalkos artifact type or %s annotation; %s", ErrNotChalkos, FormatAnnotation, supported())
	default:
		return nil, fmt.Errorf("its manifest, of the artifact type %q and the config media type %q, is the image of no supported format; %s", m.ArtifactType, m.Config.MediaType, supported())
	}
}

// namesChalkos reports whether m names a chalkos image format: a chalkos artifact type or config
// media type, or a format annotation.
func namesChalkos(m *v1.Manifest) bool {
	_, format := m.Annotations[FormatAnnotation]
	return format || strings.HasPrefix(m.ArtifactType, chalkosMediaTypePrefix) || strings.HasPrefix(string(m.Config.MediaType), chalkosMediaTypePrefix)
}

// supported names the supported formats, for an error.
func supported() string {
	var names []string
	for _, f := range Formats {
		names = append(names, f.Name()+" ("+f.Describe()+")")
	}
	return "the supported formats are " + strings.Join(names, "; ")
}

// defaultFormat stores the images of every platform no format of Formats names: metal, kvm and a
// flavor's own platforms. A new format names its platforms and leaves this alone.
var defaultFormat = DiskFormat

// FormatOfPlatform is the format that stores the images of the platform: the one format of
// Formats that names it, or else the default format, the disk format.
func FormatOfPlatform(platform string) (Format, error) {
	if platform == "" {
		return nil, errors.New("the image names no platform")
	}
	var named []Format
	for _, f := range Formats {
		if slices.Contains(f.Platforms(), platform) {
			named = append(named, f)
		}
	}
	switch len(named) {
	case 0:
		return defaultFormat, nil
	case 1:
		return named[0], nil
	default:
		return nil, fmt.Errorf("the %s and %s formats both name the platform %q", named[0].Name(), named[1].Name(), platform)
	}
}

// Resolve reads the chalkos image whose root manifest is root from s, through the format FormatOf
// finds, and refuses a header that names a platform whose images another format stores.
func Resolve(ctx context.Context, s Store, root v1.Image) (*Manifests, error) {
	m, err := root.Manifest()
	if err != nil {
		return nil, err
	}
	f, err := FormatOf(m)
	if err != nil {
		return nil, err
	}
	ms, err := f.Resolve(ctx, s, root)
	if err != nil {
		return nil, err
	}
	g, err := FormatOfPlatform(ms.Header.Platform)
	if err != nil {
		return nil, err
	}
	if g != f {
		return nil, fmt.Errorf("it is an image of the %s format, but its header names the platform %s, whose images the %s format stores", f.Name(), ms.Header.Platform, g.Name())
	}
	return ms, nil
}

// NewManifests is the chalkos image of root and its referrers, resolved through root's format as
// Resolve resolves an image a registry serves: chalkbuild oci and sign, and tests, check images
// they build with it. It refuses a referrer the format does not bind to root.
func NewManifests(ctx context.Context, root v1.Image, referrers ...v1.Image) (*Manifests, error) {
	s := memoryStore{}
	for _, img := range append([]v1.Image{root}, referrers...) {
		d, err := img.Digest()
		if err != nil {
			return nil, err
		}
		s[d] = img
	}
	ms, err := Resolve(ctx, s, root)
	if err != nil {
		return nil, err
	}
	if len(ms.Referrers) != len(referrers) {
		return nil, fmt.Errorf("the %s format binds %d referrers to the image, not the %d given", ms.Format.Name(), len(ms.Referrers), len(referrers))
	}
	return ms, nil
}

// memoryStore is the Store of images held in memory, by digest.
type memoryStore map[v1.Hash]v1.Image

func (s memoryStore) Image(_ context.Context, d v1.Hash) (v1.Image, error) {
	img, ok := s[d]
	if !ok {
		return nil, fmt.Errorf("no manifest %s was given", d)
	}
	return img, nil
}

func (s memoryStore) Referrers(_ context.Context, d v1.Hash, artifactType string) ([]v1.Descriptor, error) {
	var out []v1.Descriptor
	for _, img := range s {
		m, err := img.Manifest()
		if err != nil {
			return nil, err
		}
		if m.ArtifactType != artifactType || m.Subject == nil || m.Subject.Digest != d {
			continue
		}
		desc, err := descriptorOf(img)
		if err != nil {
			return nil, err
		}
		out = append(out, desc)
	}
	slices.SortFunc(out, func(a, b v1.Descriptor) int { return strings.Compare(a.Digest.String(), b.Digest.String()) })
	return out, nil
}

// formatName is f's name, or none for no format.
func formatName(f Format) string {
	if f == nil {
		return "no"
	}
	return f.Name()
}
