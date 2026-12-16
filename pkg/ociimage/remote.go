package ociimage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/chalkos-dev/chalkos/pkg/schema"
)

// ParseReference parses a reference to an image in a registry, which must name its registry and
// a tag or a digest, such as ghcr.io/example/node-metal:v1.
func ParseReference(ref string) (name.Reference, error) {
	r, err := name.ParseReference(ref, name.StrictValidation)
	if err != nil {
		return nil, fmt.Errorf("%q is no image reference with a registry and a tag or digest: %w", ref, err)
	}
	return r, nil
}

// KeychainSource is the registry ref names, with the credentials of the default keychain, which
// it reaches over plain HTTP where go-containerregistry does: at localhost:<port>, *.localhost,
// 127.0.0.1, ::1 and RFC 1918 addresses, each with an optional port, after HTTPS fails. Any
// other registry it reaches over HTTPS alone.
func KeychainSource(ref string) (Source, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return Source{}, err
	}
	auth, err := authn.DefaultKeychain.Resolve(r.Context())
	if err != nil {
		return Source{}, fmt.Errorf("the credentials of %s: %w", r.Context().RegistryStr(), err)
	}
	return Source{Auth: auth, Insecure: r.Context().Scheme() == "http"}, nil
}

// Push pushes the image's manifests to ref through src, which names no endpoint: each by digest,
// the root first, then the tag ref names, if any, so that a tag never names an image whose
// referrers the registry lacks. A registry without the referrers API indexes each referrer in the
// sha256-<digest> fallback tag. It returns the root's reference by digest, repository@sha256:….
func Push(ctx context.Context, ms *Manifests, ref string, src Source) (string, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return "", err
	}
	if src.Endpoint != "" {
		return "", fmt.Errorf("push %s: a push goes to the registry the reference names, not to the mirror %s", ref, src.Endpoint)
	}
	s, err := newSource(r, src)
	if err != nil {
		return "", err
	}
	descs, err := ms.Descriptors()
	if err != nil {
		return "", err
	}
	root := descs[0].Digest
	if d, ok := r.(name.Digest); ok && d.DigestStr() != root.String() {
		return "", fmt.Errorf("push %s: the image's root manifest is %s", ref, root)
	}
	p, err := remote.NewPusher(s.opts...)
	if err != nil {
		return "", err
	}
	repo := s.ref.Context()
	for i, img := range ms.All() {
		if err := p.Push(ctx, repo.Digest(descs[i].Digest.String()), img); err != nil {
			return "", fmt.Errorf("push %s: the manifest %s: %w", ref, descs[i].Digest, err)
		}
	}
	for i, img := range ms.Referrers {
		if err := ensureReferred(ctx, p, repo, s.opts, root, img, descs[i+1]); err != nil {
			return "", fmt.Errorf("push %s: the referrer %s: %w", ref, descs[i+1].Digest, err)
		}
	}
	if t, ok := s.ref.(name.Tag); ok {
		if err := p.Push(ctx, t, ms.Root); err != nil {
			return "", fmt.Errorf("push %s: the tag: %w", ref, err)
		}
	}
	return r.Context().Digest(root.String()).String(), nil
}

// ensureReferred makes the registry list img, whose descriptor is desc, among the referrers of
// the manifest subject. go-containerregistry adds a referrer to the sha256-<digest> fallback index
// of a registry without the referrers API only when it uploads the referrer's manifest; a push
// retried after the index update failed finds the manifest there, uploads nothing, and would tag
// an image whose contract no reader finds. ensureReferred adds the descriptor to that index then.
func ensureReferred(ctx context.Context, p *remote.Pusher, repo name.Repository, opts []remote.Option, subject v1.Hash, img v1.Image, desc v1.Descriptor) error {
	listed, err := RemoteStore(repo, opts).Referrers(ctx, subject, desc.ArtifactType)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(listed, func(d v1.Descriptor) bool { return d.Digest == desc.Digest }) {
		return nil
	}
	m, err := img.Manifest()
	if err != nil {
		return err
	}
	tag := repo.Tag(strings.Replace(subject.String(), ":", "-", 1))
	idx := v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex}
	got, err := remote.Get(tag, append(opts, remote.WithContext(ctx))...)
	if te, ok := errors.AsType[*transport.Error](err); ok && te.StatusCode == http.StatusNotFound {
		err = nil
	} else if err == nil {
		err = json.Unmarshal(got.Manifest, &idx)
	}
	if err != nil {
		return fmt.Errorf("its fallback index %s: %w", tag.TagStr(), err)
	}
	entry := desc
	entry.Annotations = m.Annotations
	idx.Manifests = append(slices.DeleteFunc(idx.Manifests, func(d v1.Descriptor) bool { return d.Digest == desc.Digest }), entry)
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	return p.Put(ctx, tag, rawIndex(raw))
}

// rawIndex is an index manifest as Pusher.Put writes it.
type rawIndex []byte

func (r rawIndex) RawManifest() ([]byte, error)        { return r, nil }
func (r rawIndex) MediaType() (types.MediaType, error) { return types.OCIImageIndex, nil }

// Remote is r as src reaches it, and the go-containerregistry options that reach it with src's
// credentials, trust and client certificate, to read or write any image or index there, as
// chalkbuild copy does.
func Remote(r name.Reference, src Source) (name.Reference, []remote.Option, error) {
	s, err := newSource(r, src)
	if err != nil {
		return nil, nil, err
	}
	return s.ref, s.opts, nil
}

// Artifact is a chalkos image in a registry, pinned to its root manifest's digest: its format,
// its header, its contract and the contract's metadata.json.
type Artifact struct {
	// Format is the image's format.
	Format Format
	// Reference is the image's repository and root manifest digest, repository@sha256:…: the
	// runnable manifest's for a container image, which docker run and the cluster files name.
	Reference string
	// ContractReference is the contract manifest's repository@sha256:… when another manifest than
	// the root holds the contract, a container image's referrer; empty for a node image.
	ContractReference string
	Header            Header
	Contract          Contract
	Metadata          schema.Metadata
	// ContractDigest is the digest of the contract layer, which a container image's runnable
	// manifest pins.
	ContractDigest v1.Hash
	// Manifest is the manifest holding the contract layer: the root's for a node image, whose
	// layers' descriptors Descriptor finds.
	Manifest v1.Manifest
}

// Descriptor is the descriptor of a node image's layer of the media type: its digest and size.
// It refuses an image of another format than the disk format, whose layers no node installs.
func (a *Artifact) Descriptor(mediaType types.MediaType) (v1.Descriptor, error) {
	if a.Format != DiskFormat {
		return v1.Descriptor{}, fmt.Errorf("it is an image of the %s format; a node installs images of the disk format", formatName(a.Format))
	}
	return find(&a.Manifest, mediaType)
}

// Read resolves ref, by tag or by digest, to its manifest's digest and reads the header and the
// contract layer of the chalkos image there, from the first of sources that serves them. A source
// that cannot be reached, answers 401, 403, 404, 429 or 5xx, or gives no answer within
// sourceTimeout is passed over, as Pull passes over one, and the error of the last names each one
// passed over. No sources is KeychainSource's. The artifact's Reference names ref's own
// repository, never a mirror's. Read resolves the image through its format (see Format) and
// refuses an index, a manifest of no supported format, a format whose platforms do not include
// the header's, and a contract whose metadata.json describes another image than the header.
func Read(ctx context.Context, ref string, sources []Source) (*Artifact, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return nil, err
	}
	if len(sources) == 0 {
		s, err := KeychainSource(ref)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		sources = []Source{s}
	}
	var passed []string
	for i, s := range sources {
		src, err := newSource(r, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		sctx, cancel := context.WithTimeout(ctx, sourceTimeout)
		a, err := readFrom(sctx, r, src)
		timedOut := err != nil && sctx.Err() != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded)
		cancel()
		if err == nil {
			return a, nil
		}
		if timedOut {
			err = fmt.Errorf("no answer from %s within %v: %w", src.name, sourceTimeout, err)
		}
		if i == len(sources)-1 || ctx.Err() != nil || !(timedOut || passable(err)) {
			return nil, after(err, passed)
		}
		passed = append(passed, passedOver(src, err))
	}
	return nil, fmt.Errorf("%s: no source to read from", ref)
}

// readFrom reads the image r names from one source, through its format. The errors of the
// registry's answers name their URL, and the others r.
func readFrom(ctx context.Context, r name.Reference, src source) (*Artifact, error) {
	desc, err := src.puller.Get(ctx, src.ref)
	if err != nil {
		return nil, err
	}
	root, err := imageOf(desc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	ms, err := Resolve(ctx, RemoteStore(src.ref.Context(), src.opts), root)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	a, err := artifactOf(r.Context(), ms)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	return a, nil
}

// artifactOf is the Artifact of ms in repo: its references name repo, never a mirror's.
func artifactOf(repo name.Repository, ms *Manifests) (*Artifact, error) {
	root, err := ms.Root.Digest()
	if err != nil {
		return nil, err
	}
	cd, err := ms.ContractManifest.Digest()
	if err != nil {
		return nil, err
	}
	m, err := ms.ContractManifest.Manifest()
	if err != nil {
		return nil, err
	}
	a := &Artifact{
		Format:         ms.Format,
		Reference:      repo.Digest(root.String()).String(),
		Header:         ms.Header,
		Contract:       ms.Contract,
		Metadata:       ms.Metadata,
		ContractDigest: ms.ContractDigest,
		Manifest:       *m,
	}
	if cd != root {
		a.ContractReference = repo.Digest(cd.String()).String()
	}
	return a, nil
}

// FetchManifests is the image a reference by digest names, with every manifest of its format,
// read through src, as a pull of a layout writes them. go-containerregistry checks each manifest
// against its digest once it fetches it.
func FetchManifests(ctx context.Context, ref string, src Source) (*Manifests, error) {
	d, err := name.NewDigest(ref, name.StrictValidation)
	if err != nil {
		return nil, fmt.Errorf("%q is no image reference by digest, repository@sha256:…: %w", ref, err)
	}
	s, err := newSource(d, src)
	if err != nil {
		return nil, err
	}
	desc, err := s.puller.Get(ctx, s.ref)
	if err != nil {
		return nil, err
	}
	root, err := imageOf(desc)
	if err != nil {
		return nil, err
	}
	return Resolve(ctx, RemoteStore(s.ref.Context(), s.opts), root)
}

// imageOf is the image a descriptor names, refusing an index.
func imageOf(desc *remote.Descriptor) (v1.Image, error) {
	if !desc.MediaType.IsImage() {
		return nil, fmt.Errorf("it is a %s, not an image manifest; a chalkos image's root is one manifest", desc.MediaType)
	}
	return desc.Image()
}

// contractOf reads img's contract layer and refuses one whose metadata.json describes another
// image than h.
func contractOf(img v1.Image, h Header) (Contract, schema.Metadata, error) {
	c, err := ReadContract(img)
	if err != nil {
		return Contract{}, schema.Metadata{}, err
	}
	md, err := schema.ParseMetadata(c.Metadata)
	if err == nil {
		err = describes(md, h)
	}
	if err != nil {
		return Contract{}, schema.Metadata{}, fmt.Errorf("the contract layer's %w", err)
	}
	return c, md, nil
}
