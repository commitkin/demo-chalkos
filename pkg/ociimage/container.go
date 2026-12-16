package ociimage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/chalkos-dev/chalkos/pkg/constants"
	"github.com/chalkos-dev/chalkos/pkg/schema"
)

// ContainerFormat stores a container image, which Docker runs: a runnable image manifest
// annotated with the format, container, the digest of the image's contract layer, and the image's
// name and root hash; and its contract as an OCI referrer of the artifact type
// application/vnd.chalkos.image.contract.v1 whose subject is the runnable manifest. It stores the
// container platform.
var ContainerFormat Format = containerFormat{}

// ErrNoReferrer is the error of a runnable image without the contract referrer its manifest
// pins. Read passes over a mirror without the referrer for the next source.
var ErrNoReferrer = errors.New("no chalkos referrer")

type containerFormat struct{}

func (containerFormat) Name() string { return "container" }

func (f containerFormat) Describe() string {
	return "a runnable image manifest annotated " + FormatAnnotation + "=" + f.Name() + ", whose contract is an OCI referrer of the artifact type " + ContractArtifactType + " that the manifest pins by its " + ContractAnnotation + " annotation"
}

// Platforms names the container platform.
func (containerFormat) Platforms() []string { return []string{constants.ContainerPlatform} }

func (f containerFormat) Owns(m *v1.Manifest) bool {
	return m.ArtifactType == "" && m.Config.MediaType.IsConfig() && m.Annotations[FormatAnnotation] == f.Name()
}

// Resolve finds the contract referrer root pins: the first referrer of root whose one contract
// layer has the digest of root's contract annotation and that describes the image root's
// annotations name, its root hash and its name. It ignores every other referrer, so whoever can
// push to the repository, or serves it as a mirror, can add referrers but cannot change the
// contract a reader accepts for the runnable manifest's digest. A referrer that holds the pinned
// layer but describes another image fails the read only when no other one describes the image.
func (containerFormat) Resolve(ctx context.Context, s Store, root v1.Image) (*Manifests, error) {
	m, err := root.Manifest()
	if err != nil {
		return nil, err
	}
	rootHash := m.Annotations[RootHashAnnotation]
	if !schema.IsRootHash(rootHash) {
		return nil, fmt.Errorf("its manifest's %s is %q, not 64 lower-case hex digits", RootHashAnnotation, rootHash)
	}
	pinned, err := v1.NewHash(m.Annotations[ContractAnnotation])
	if err != nil {
		return nil, fmt.Errorf("its manifest's %s is %q, which pins no contract layer: %w", ContractAnnotation, m.Annotations[ContractAnnotation], err)
	}
	subject, err := root.Digest()
	if err != nil {
		return nil, err
	}
	descs, err := s.Referrers(ctx, subject, ContractArtifactType)
	if err != nil {
		return nil, fmt.Errorf("its referrers: %w", err)
	}
	seen := map[v1.Hash]bool{}
	var unread []string
	var invalid []error
	for _, d := range descs {
		if seen[d.Digest] {
			continue
		}
		seen[d.Digest] = true
		img, err := s.Image(ctx, d.Digest)
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s: %v", d.Digest, err))
			continue
		}
		if !pins(img, subject, pinned) {
			continue
		}
		ms, err := containerManifests(root, img, pinned, rootHash, m.Annotations[NameAnnotation])
		if err != nil {
			invalid = append(invalid, fmt.Errorf("its contract referrer %s: %w", d.Digest, err))
			continue
		}
		return ms, nil
	}
	// A referrer that holds the pinned layer but does not describe the image fails the read when
	// no other one does: the contract is there, and something is wrong with it.
	if len(invalid) > 0 {
		return nil, errors.Join(invalid...)
	}
	err = fmt.Errorf("%w: no referrer of the artifact type %s holds the contract layer %s its manifest pins", ErrNoReferrer, ContractArtifactType, pinned)
	if len(unread) > 0 {
		err = fmt.Errorf("%w; %d referrers could not be read: %s", err, len(unread), strings.Join(unread, "; "))
	}
	return nil, err
}

// pins reports whether img is a contract artifact that refers to subject and whose contract layer
// has the digest pinned.
func pins(img v1.Image, subject, pinned v1.Hash) bool {
	m, err := img.Manifest()
	if err != nil || m.ArtifactType != ContractArtifactType || m.Subject == nil || m.Subject.Digest != subject {
		return false
	}
	d, err := find(m, ContractType)
	return err == nil && d.Digest == pinned
}

// containerManifests is the container image of root and its contract artifact img, whose
// contract layer is pinned. The contract must describe the image of the root hash and the name
// root's annotations give.
func containerManifests(root, img v1.Image, pinned v1.Hash, rootHash, name string) (*Manifests, error) {
	h, err := ReadContractHeader(img)
	if err != nil {
		return nil, err
	}
	if h.RootHash != rootHash {
		return nil, fmt.Errorf("its header names the root hash %s, but the runnable manifest's %s names %s", h.RootHash, RootHashAnnotation, rootHash)
	}
	c, md, err := contractOf(img, h)
	if err != nil {
		return nil, err
	}
	if md.Name != name {
		return nil, fmt.Errorf("its metadata.json names the image %q, but the runnable manifest's %s names %q", md.Name, NameAnnotation, name)
	}
	return &Manifests{Format: ContainerFormat, Root: root, Referrers: []v1.Image{img}, Header: h, Contract: c, Metadata: md, ContractManifest: img, ContractDigest: pinned}, nil
}
