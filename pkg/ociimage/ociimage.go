// Package ociimage reads and writes chalkos images as OCI manifests, in the formats Formats
// lists. A node image, of the disk format, is one image manifest of the artifact type
// application/vnd.chalkos.image.v1, whose config is the image's header, whose layers are its
// store, hash tree, UKI, boot loader and contract, stored uncompressed, and whose annotations are
// those of its metadata.json. A container image, of the container format, is a runnable image
// with its contract as an OCI referrer of the artifact type
// application/vnd.chalkos.image.contract.v1. A layer is found by its media type, not its
// position.
package ociimage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/chalkos-dev/chalkos/pkg/schema"
)

// ArtifactType is the artifact type of a node image's manifest, of the disk format.
const ArtifactType = "application/vnd.chalkos.image.v1"

// ContractArtifactType is the artifact type of a container image's contract artifact: the
// header as config and the contract as its one layer, the referrer of the runnable image.
const ContractArtifactType = "application/vnd.chalkos.image.contract.v1"

// The annotations of a container image's runnable manifest: its format, which tells it from
// another image that names a chalkos image, such as a KubeVirt containerDisk; the digest of its
// contract layer, which pins the one contract referrer a reader accepts; and the name and root
// hash of the chalkos image, which that contract must describe.
const (
	FormatAnnotation   = "dev.chalkos.image.format"
	ContractAnnotation = "dev.chalkos.image.contract"
	NameAnnotation     = "dev.chalkos.image.name"
	RootHashAnnotation = "dev.chalkos.image.root-hash"
)

// The media types of a chalkos image's config and layers.
const (
	HeaderType     types.MediaType = "application/vnd.chalkos.image.header.v1+json"
	StoreType      types.MediaType = "application/vnd.chalkos.image.store.v1"
	HashTreeType   types.MediaType = "application/vnd.chalkos.image.hash-tree.v1"
	UKIType        types.MediaType = "application/vnd.chalkos.image.uki.v1"
	BootLoaderType types.MediaType = "application/vnd.chalkos.image.boot-loader.v1"
	ContractType   types.MediaType = "application/vnd.chalkos.image.contract.v1.tar"
)

// layerTypes are the media types of a node image's layers, in the order Build writes them.
var layerTypes = []types.MediaType{StoreType, HashTreeType, UKIType, BootLoaderType, ContractType}

// contractLayerTypes are the media types of a contract artifact's layers.
var contractLayerTypes = []types.MediaType{ContractType}

// Header is a chalkos image's config: what identifies the image and what it runs on.
type Header struct {
	// ImageID is the image's ID, as its os-release names it.
	ImageID string `json:"imageId"`
	// RootHash is the verity root hash of the image's store, in lower-case hex.
	RootHash string `json:"rootHash"`
	// Architecture is the architecture the image runs on, as systemd names it: x86-64 or arm64.
	Architecture string `json:"architecture"`
	// Platform is the platform the image is built for, such as metal or kvm.
	Platform string `json:"platform"`
	// Revision and Tag are the git revision and tag the image was built from, as its
	// metadata.json names them; empty when the build named none.
	Revision string `json:"revision"`
	Tag      string `json:"tag"`
}

// check refuses a header that names no image ID, architecture or platform, or no root hash of 64
// lower-case hex digits.
func (h Header) check() error {
	switch {
	case h.ImageID == "" || h.Architecture == "" || h.Platform == "":
		return fmt.Errorf("its header names no image ID, architecture or platform: %+v", h)
	case !schema.IsRootHash(h.RootHash):
		return fmt.Errorf("its header names the root hash %q, which is not 64 lower-case hex digits", h.RootHash)
	}
	return nil
}

// Blob is a layer's content: its media type, size and digest, and how to read it.
type Blob struct {
	MediaType types.MediaType
	Size      int64
	Digest    v1.Hash
	Open      func() (io.ReadCloser, error)
}

// newBlob is the blob of the media type that open reads; newBlob reads it once for its size and
// digest.
func newBlob(mediaType types.MediaType, open func() (io.ReadCloser, error)) (Blob, error) {
	r, err := open()
	if err != nil {
		return Blob{}, err
	}
	defer r.Close()
	digest, size, err := v1.SHA256(r)
	if err != nil {
		return Blob{}, err
	}
	return Blob{MediaType: mediaType, Size: size, Digest: digest, Open: open}, nil
}

// BytesBlob is the blob of data.
func BytesBlob(mediaType types.MediaType, data []byte) Blob {
	digest, size, _ := v1.SHA256(bytes.NewReader(data))
	return Blob{MediaType: mediaType, Size: size, Digest: digest, Open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}}
}

// FileBlob is the blob of a file.
func FileBlob(mediaType types.MediaType, path string) (Blob, error) {
	return newBlob(mediaType, func() (io.ReadCloser, error) { return os.Open(path) })
}

// SectionBlob is the blob of a section of a file, such as a raw image's store.
func SectionBlob(mediaType types.MediaType, s *io.SectionReader) (Blob, error) {
	return newBlob(mediaType, func() (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(s, 0, s.Size())), nil
	})
}

// Build is the chalkos image of the header, the manifest's annotations and the blobs of its store,
// hash tree, UKI, boot loader and contract.
func Build(h Header, annotations map[string]string, store, hashTree, uki, bootLoader, contract Blob) (v1.Image, error) {
	if err := h.check(); err != nil {
		return nil, fmt.Errorf("the image: %w", err)
	}
	config, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return build(ArtifactType, config, annotations, layerTypes, []Blob{store, hashTree, uki, bootLoader, contract}, nil)
}

// BuildContract is the contract artifact of a container image: the header, the manifest's
// annotations and the contract layer, referring to subject, the runnable image's manifest.
// NewManifests and Resolve check that the header names a platform of the container format.
func BuildContract(h Header, annotations map[string]string, contract Blob, subject v1.Descriptor) (v1.Image, error) {
	if err := h.check(); err != nil {
		return nil, fmt.Errorf("the contract: %w", err)
	}
	config, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return build(ContractArtifactType, config, annotations, contractLayerTypes, []Blob{contract}, &subject)
}

// Replace is img with the blobs in place of its layers of their media types; its config, its
// annotations and its other layers stay as they are. It refuses an img whose manifest holds a layer besides the five
// known ones.
func Replace(img v1.Image, blobs ...Blob) (v1.Image, error) {
	if _, err := ReadHeader(img); err != nil {
		return nil, err
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	if len(m.Layers) != len(layerTypes) {
		return nil, fmt.Errorf("it has %d layers, not the %d of a chalkos image", len(m.Layers), len(layerTypes))
	}
	config, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	layers := make([]Blob, len(layerTypes))
	for i, mt := range layerTypes {
		if j := slices.IndexFunc(blobs, func(b Blob) bool { return b.MediaType == mt }); j >= 0 {
			layers[i] = blobs[j]
			continue
		}
		l, err := Layer(img, mt)
		if err != nil {
			return nil, err
		}
		digest, err := l.Digest()
		if err != nil {
			return nil, err
		}
		size, err := l.Size()
		if err != nil {
			return nil, err
		}
		layers[i] = Blob{MediaType: mt, Size: size, Digest: digest, Open: l.Compressed}
	}
	return build(ArtifactType, config, m.Annotations, layerTypes, layers, nil)
}

// build is the image of the artifact type, config, annotations and layers, of the media types of
// kinds in order, which refers to subject unless it is nil.
func build(artifactType string, config []byte, annotations map[string]string, kinds []types.MediaType, layers []Blob, subject *v1.Descriptor) (v1.Image, error) {
	if len(layers) != len(kinds) {
		return nil, fmt.Errorf("%d layers, not the %d of %s", len(layers), len(kinds), artifactType)
	}
	configDigest, configSize, err := v1.SHA256(bytes.NewReader(config))
	if err != nil {
		return nil, err
	}
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  artifactType,
		Config:        v1.Descriptor{MediaType: HeaderType, Size: configSize, Digest: configDigest},
		Annotations:   annotations,
		Subject:       subject,
	}
	a := &artifact{config: config, blobs: map[v1.Hash]Blob{}}
	for i, b := range layers {
		if b.MediaType != kinds[i] {
			return nil, fmt.Errorf("layer %d is of the media type %s, not %s", i, b.MediaType, kinds[i])
		}
		if _, dup := a.blobs[b.Digest]; dup {
			return nil, fmt.Errorf("two layers share the digest %s", b.Digest)
		}
		m.Layers = append(m.Layers, v1.Descriptor{MediaType: b.MediaType, Size: b.Size, Digest: b.Digest})
		a.blobs[b.Digest] = b
	}
	if a.manifest, err = json.Marshal(m); err != nil {
		return nil, err
	}
	return partial.CompressedToImage(a)
}

// artifact is a chalkos image as go-containerregistry reads one.
type artifact struct {
	config, manifest []byte
	blobs            map[v1.Hash]Blob
}

func (a *artifact) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }
func (a *artifact) RawConfigFile() ([]byte, error)      { return a.config, nil }
func (a *artifact) RawManifest() ([]byte, error)        { return a.manifest, nil }

func (a *artifact) LayerByDigest(h v1.Hash) (partial.CompressedLayer, error) {
	b, ok := a.blobs[h]
	if !ok {
		return nil, fmt.Errorf("the image has no layer %s", h)
	}
	return layer{b}, nil
}

// layer is a blob as go-containerregistry reads a layer.
type layer struct{ b Blob }

func (l layer) Digest() (v1.Hash, error)            { return l.b.Digest, nil }
func (l layer) Size() (int64, error)                { return l.b.Size, nil }
func (l layer) MediaType() (types.MediaType, error) { return l.b.MediaType, nil }
func (l layer) Compressed() (io.ReadCloser, error)  { return l.b.Open() }

// ReadHeader checks that img is a node image's manifest, of the disk format's artifact type and
// with one layer of each of its media types, and returns its header.
func ReadHeader(img v1.Image) (Header, error) { return readHeader(img, ArtifactType, layerTypes) }

// ReadContractHeader checks that img is a container image's contract artifact and returns its
// header.
func ReadContractHeader(img v1.Image) (Header, error) {
	return readHeader(img, ContractArtifactType, contractLayerTypes)
}

// readHeader checks that img's manifest is of the artifact type, with a header as config and one
// layer of each of kinds, and returns its header.
func readHeader(img v1.Image, artifactType string, kinds []types.MediaType) (Header, error) {
	m, err := img.Manifest()
	if err != nil {
		return Header{}, err
	}
	if m.ArtifactType != artifactType || m.Config.MediaType != HeaderType {
		return Header{}, fmt.Errorf("its artifact type is %q and its config's media type %q, not %s and %s", m.ArtifactType, m.Config.MediaType, artifactType, HeaderType)
	}
	for _, mt := range kinds {
		if _, err := find(m, mt); err != nil {
			return Header{}, err
		}
	}
	config, err := img.RawConfigFile()
	if err != nil {
		return Header{}, err
	}
	var h Header
	if err := json.Unmarshal(config, &h); err != nil {
		return Header{}, fmt.Errorf("its header: %w", err)
	}
	if err := h.check(); err != nil {
		return Header{}, err
	}
	return h, nil
}

// Layer is the layer of img of the media type.
func Layer(img v1.Image, mediaType types.MediaType) (v1.Layer, error) {
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	d, err := find(m, mediaType)
	if err != nil {
		return nil, err
	}
	return img.LayerByDigest(d.Digest)
}

// find is the one layer of the manifest of the media type.
func find(m *v1.Manifest, mediaType types.MediaType) (v1.Descriptor, error) {
	var found []v1.Descriptor
	for _, l := range m.Layers {
		if l.MediaType == mediaType {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		return v1.Descriptor{}, fmt.Errorf("it has %d layers of the media type %s, not one", len(found), mediaType)
	}
	return found[0], nil
}
