package imagepull

import (
	"testing"

	"github.com/chalkos-dev/chalkos/pkg/ociimage"
)

// Every format of ociimage.Formats has a row in formats.
func TestEveryFormatPulls(t *testing.T) {
	for _, f := range ociimage.Formats {
		if _, err := formatOf(f); err != nil {
			t.Error(err)
		}
	}
}
