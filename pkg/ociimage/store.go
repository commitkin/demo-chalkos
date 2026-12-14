package ociimage

import (
	"context"
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// RemoteStore is the Store of the repository repo of a registry, reached with opts as Remote
// makes them: Read and FetchManifests read through one.
func RemoteStore(repo name.Repository, opts []remote.Option) Store {
	return remoteStore{repo: repo, opts: opts}
}

type remoteStore struct {
	repo name.Repository
	opts []remote.Option
}

func (s remoteStore) Image(ctx context.Context, d v1.Hash) (v1.Image, error) {
	desc, err := remote.Get(s.repo.Digest(d.String()), append(s.opts, remote.WithContext(ctx))...)
	if err != nil {
		return nil, err
	}
	return imageOf(desc)
}

// Referrers asks the registry's referrers API, or reads the sha256-<digest> fallback tag of a
// registry without one, as remote.Referrers does.
func (s remoteStore) Referrers(ctx context.Context, d v1.Hash, artifactType string) ([]v1.Descriptor, error) {
	idx, err := remote.Referrers(s.repo.Digest(d.String()), append(s.opts, remote.WithContext(ctx), remote.WithFilter("artifactType", artifactType))...)
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	return ofArtifactType(im.Manifests, artifactType), nil
}

// ofArtifactType are the descriptors of the artifact type; a registry may ignore the filter.
func ofArtifactType(descs []v1.Descriptor, artifactType string) []v1.Descriptor {
	var out []v1.Descriptor
	for _, d := range descs {
		if d.ArtifactType == artifactType {
			out = append(out, d)
		}
	}
	return out
}

// LayoutStore is the Store of the OCI image layout whose index is idx: an image's layout, which
// ReadLayout reads, or a directory that holds many images.
func LayoutStore(idx v1.ImageIndex) Store { return layoutStore{idx} }

type layoutStore struct{ idx v1.ImageIndex }

func (s layoutStore) Image(_ context.Context, d v1.Hash) (v1.Image, error) {
	im, err := s.idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	for _, desc := range im.Manifests {
		if desc.Digest == d {
			return layoutImage(s.idx, desc)
		}
	}
	return nil, fmt.Errorf("its index.json names no manifest %s", d)
}

// Referrers are the entries of index.json of the artifact type whose manifest's subject is d.
func (s layoutStore) Referrers(_ context.Context, d v1.Hash, artifactType string) ([]v1.Descriptor, error) {
	im, err := s.idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var out []v1.Descriptor
	for _, desc := range ofArtifactType(im.Manifests, artifactType) {
		img, err := layoutImage(s.idx, desc)
		if err != nil {
			return nil, err
		}
		m, err := img.Manifest()
		if err != nil {
			return nil, err
		}
		if m.Subject != nil && m.Subject.Digest == d {
			out = append(out, desc)
		}
	}
	return out, nil
}

// layoutImage is the image desc names in a layout's index, its manifest and config checked
// against their digests; VerifiedReader checks the layers.
func layoutImage(idx v1.ImageIndex, desc v1.Descriptor) (v1.Image, error) {
	if !desc.MediaType.IsImage() {
		return nil, fmt.Errorf("its index.json names %s, a %s, not an image manifest", desc.Digest, desc.MediaType)
	}
	img, err := idx.Image(desc.Digest)
	if err != nil {
		return nil, err
	}
	rawManifest, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	if err := checkBlobDigest(rawManifest, desc.Digest, desc.Size); err != nil {
		return nil, fmt.Errorf("its manifest %s %w", desc.Digest, err)
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	config, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	if err := checkBlobDigest(config, m.Config.Digest, m.Config.Size); err != nil {
		return nil, fmt.Errorf("its config %w", err)
	}
	return img, nil
}
