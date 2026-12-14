// Package imagepull pulls a chalkos image from a registry, by tag or by digest, into a local
// directory: an image directory as nix build makes it, which everything that reads one accepts,
// or the OCI layout the registry serves, whose manifest keeps its digest. A pull checks the image
// as a node does: its header against its manifest and contract, every part against its digest
// and the store against its hash tree. What a pull writes for an image depends on its format;
// formats names each.
package imagepull

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/chalkos-dev/chalkos/pkg/atomicfile"
	"github.com/chalkos-dev/chalkos/pkg/ociimage"
)

// Pulled is the image a pull resolved its reference to.
type Pulled struct {
	// Reference is the image's repository and manifest digest, repository@sha256:….
	Reference string
	Header    ociimage.Header
	// Present is set when the directory held the image already, which the pull left as it was.
	Present bool
}

// Directory pulls the image ref names, by tag or by digest, into dir as an image directory: the
// raw disk image with repart-output.json and every file of the contract: metadata.json, schemas/,
// repart.d/ and the optional files at its root. The tag is resolved once, and every fetch after
// it names the digest.
//
// dir must not exist, be empty, or hold the same image already: a directory ociimage.FromDirectory
// reads as the image of the same manifest digest, which the pull leaves as it is. dir appears only
// once the whole image is written and checked. Every fetch goes through src.
func Directory(ctx context.Context, ref, dir string, src ociimage.Source) (Pulled, error) {
	return pull(ctx, ref, dir, src, false)
}

// Layout pulls the image ref names, by tag or by digest, into dir as the OCI image layout of every
// manifest of the image's format, as the registry serves them, byte for byte, so that pushing the
// layout keeps their digests. dir
// must not exist, be empty, or hold the layout of the same digest already, as Directory's dir.
func Layout(ctx context.Context, ref, dir string, src ociimage.Source) (Pulled, error) {
	return pull(ctx, ref, dir, src, true)
}

// pull reads ref's image, refuses a dir that holds another image, and writes dir unless it holds
// the image already: as an image directory, or with layout as the OCI layout, both as the row of
// the image's format in formats says.
func pull(ctx context.Context, ref, dir string, src ociimage.Source, layout bool) (Pulled, error) {
	a, err := ociimage.Read(ctx, ref, []ociimage.Source{src})
	if err != nil {
		return Pulled{}, fmt.Errorf("pull %s: %w", ref, err)
	}
	f, err := formatOf(a.Format)
	if err != nil {
		return Pulled{}, fmt.Errorf("pull %s: %w", ref, err)
	}
	identity, write := f.directoryIdentity, f.writeDirectory
	if layout {
		identity, write = layoutIdentity, f.writeLayout
	}
	p := Pulled{Reference: a.Reference, Header: a.Header}
	if p.Present, err = holds(ctx, dir, a, identity); err != nil || p.Present {
		return p, err
	}
	if err := atomicfile.NewDir(dir, func(tmp string) error { return write(ctx, tmp, a, src) }); err != nil {
		return p, fmt.Errorf("pull %s: %w", a.Reference, err)
	}
	return p, nil
}

// holds reports whether dir holds a's image already, as identity compares them. It removes an
// empty dir, for the pull to write it anew, and refuses a dir that holds anything else.
func holds(ctx context.Context, dir string, a *ociimage.Artifact, identity func(ctx context.Context, dir string, a *ociimage.Artifact) (string, string, error)) (bool, error) {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case len(entries) == 0:
		return false, os.Remove(dir)
	}
	got, want, err := identity(ctx, dir, a)
	if err != nil {
		return false, fmt.Errorf("%s is not empty and holds no image to compare with %s, so the pull leaves it alone: %w", dir, digestOf(a.Reference), err)
	}
	if got != want {
		return false, fmt.Errorf("%s holds the image %s, not %s; pull into a new or empty directory", dir, got, want)
	}
	return true, nil
}

// layoutIdentity is the root manifest digest of the OCI layout at dir, and a's.
func layoutIdentity(ctx context.Context, dir string, a *ociimage.Artifact) (string, string, error) {
	ms, err := ociimage.ReadLayout(ctx, dir)
	if err != nil {
		return "", "", err
	}
	d, err := ms.Root.Digest()
	return d.String(), digestOf(a.Reference), err
}

// diskIdentity is the manifest digest of the image of the image directory dir, as chalkbuild oci
// would write it, and a's.
func diskIdentity(ctx context.Context, dir string, a *ociimage.Artifact) (string, string, error) {
	img, closeImage, err := ociimage.FromDirectory(ctx, dir)
	if err != nil {
		return "", "", err
	}
	defer closeImage()
	d, err := img.Digest()
	return d.String(), digestOf(a.Reference), err
}

// digestOf is the digest of a repository@sha256:… reference.
func digestOf(ref string) string {
	_, d, _ := strings.Cut(ref, "@")
	return d
}
