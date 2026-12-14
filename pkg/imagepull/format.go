package imagepull

import (
	"context"
	"fmt"

	"github.com/chalkos-dev/chalkos/pkg/ociimage"
)

// format is how a pull handles the images of one ociimage format.
type format struct {
	// writeDirectory writes the image directory of a into tmp.
	writeDirectory func(ctx context.Context, tmp string, a *ociimage.Artifact, src ociimage.Source) error
	// directoryIdentity is what identifies the image of the image directory dir, and what
	// identifies a, for a pull to compare them.
	directoryIdentity func(ctx context.Context, dir string, a *ociimage.Artifact) (got, want string, err error)
	// checkLayout checks the layout of a written into tmp beyond its digests; nil checks nothing
	// more.
	checkLayout func(tmp string, a *ociimage.Artifact) error
}

// formats are how a pull handles each format of ociimage.Formats. Adding a format there means
// adding its row here; TestEveryFormatPulls fails until then.
var formats = map[ociimage.Format]format{
	ociimage.DiskFormat:      {writeDirectory: writeDirectory, directoryIdentity: diskIdentity, checkLayout: checkDiskLayout},
	ociimage.ContainerFormat: {writeDirectory: writeContractDirectory, directoryIdentity: contractIdentity},
}

// formatOf is how a pull handles the format f.
func formatOf(f ociimage.Format) (format, error) {
	h, ok := formats[f]
	if !ok {
		return format{}, fmt.Errorf("a pull writes no image of the %s format", f.Name())
	}
	return h, nil
}

// writeLayout writes the layout of a's image into tmp, every manifest of its format as the
// registry serves it, then runs the format's layout check.
func (f format) writeLayout(ctx context.Context, tmp string, a *ociimage.Artifact, src ociimage.Source) error {
	ms, err := ociimage.FetchManifests(ctx, a.Reference, src)
	if err != nil {
		return err
	}
	if _, err := ociimage.FillLayout(ctx, ms, tmp); err != nil {
		return err
	}
	if f.checkLayout == nil {
		return nil
	}
	return f.checkLayout(tmp, a)
}
