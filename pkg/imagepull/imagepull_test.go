package imagepull_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/chalkos-dev/chalkos/pkg/fatfs"
	"github.com/chalkos-dev/chalkos/pkg/image"
	"github.com/chalkos-dev/chalkos/pkg/image/imagetest"
	"github.com/chalkos-dev/chalkos/pkg/imagepull"
	"github.com/chalkos-dev/chalkos/pkg/ociimage"
	"github.com/chalkos-dev/chalkos/pkg/ociimage/ocitest"
	"github.com/chalkos-dev/chalkos/pkg/storage/gpt"
)

// buildImage writes an image directory, as an image's build lays it out, with the repart
// definitions of a whole system region.
func buildImage(t *testing.T, seed string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "built")
	imagetest.WriteDir(t, dir, imagetest.Image{Name: "node", Platform: "metal", Seed: seed})
	imagetest.WriteDefinitions(t, dir)
	return dir
}

// fromDirectory is the image of an image directory, with its manifest's digest.
func fromDirectory(t *testing.T, dir string) (ociimage.Header, v1.Hash) {
	t.Helper()
	img, closeImage, err := ociimage.FromDirectory(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	h, err := ociimage.ReadHeader(img)
	if err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return h, d
}

// TestDirectoryRoundTrip pulls an image by tag into an image directory that reads as the image
// pushed: the same header, contract and manifest digest. The tag resolves to the digest, which
// the pull reports. Its raw disk image has the GPT, the ESP and slot A an image's build gives it,
// and its contract's files are those of the built directory.
func TestDirectoryRoundTrip(t *testing.T) {
	built := buildImage(t, "a")
	ref := ocitest.Registry(t) + "/lab/node-metal:v1"
	pinned := ocitest.PushDirectory(t, built, ref)
	out := filepath.Join(t.TempDir(), "node-metal")

	p, err := imagepull.Directory(context.Background(), ref, out, ocitest.Source(t, ref))
	if err != nil {
		t.Fatal(err)
	}
	wantHeader, wantDigest := fromDirectory(t, built)
	if p.Reference != pinned || p.Header != wantHeader || p.Present {
		t.Errorf("pulled %+v, want %s of %+v", p, pinned, wantHeader)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("the pulled directory's mode is %v, want it readable to all", info.Mode())
	}
	h, d := fromDirectory(t, out)
	if h != wantHeader || d != wantDigest {
		t.Errorf("the pulled directory is the image %s of %+v, want %s of %+v", d, h, wantDigest, wantHeader)
	}
	got, err := ociimage.ReadContractDir(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ociimage.ReadContractDir(built)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the pulled contract is %+v, want %+v", got, want)
	}

	parts, err := image.ReadPartitions(filepath.Join(out, "repart-output.json"))
	if err != nil {
		t.Fatal(err)
	}
	id := h.RootHash[:16]
	wantParts := []image.Partition{
		{Type: "esp", Label: "esp", Offset: 1 << 20, RawSize: 4 << 20},
		{Type: "usr-x86-64-verity", Label: "store-verity_" + id, Offset: 5 << 20, RawSize: 64 << 10, RootHash: h.RootHash},
		{Type: "usr-x86-64", Label: "store_" + id, Offset: 5<<20 + 64<<10, RawSize: 155648, RootHash: h.RootHash},
	}
	if !reflect.DeepEqual(parts, wantParts) {
		t.Errorf("repart-output.json lists %+v, want %+v", parts, wantParts)
	}
	imagetest.NeedTools(t, "sfdisk")
	table, err := exec.Command("sfdisk", "--json", filepath.Join(out, "chalkos.raw")).Output()
	if err != nil {
		t.Fatal(err)
	}
	disk, err := gpt.ParseTable(filepath.Join(out, "chalkos.raw"), table)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if raw, err = os.ReadFile(filepath.Join(out, "repart-output.json")); err != nil {
		t.Fatal(err)
	}
	var listed []struct{ UUID string }
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatal(err)
	}
	wantTypes := []string{gpt.TypeESP, "77ff5f63-e7b6-4633-acf4-1565b864c0e6", "8484680c-9521-48c6-9c11-b0720656f69e"}
	for i, part := range disk {
		if part.Start*512 != wantParts[i].Offset || part.Bytes() != wantParts[i].RawSize || part.Name != wantParts[i].Label || part.Type != wantTypes[i] || part.UUID != listed[i].UUID {
			t.Errorf("the GPT's partition %d is %+v, unlike repart-output.json's %+v", i+1, part, wantParts[i])
		}
	}
	if store := disk[2].UUID; store != h.RootHash[:8]+"-"+h.RootHash[8:12]+"-"+h.RootHash[12:16]+"-"+h.RootHash[16:20]+"-"+h.RootHash[20:32] {
		t.Errorf("the store partition's UUID is %s, not the root hash's first 128 bits", store)
	}
	esp, err := fatfs.Open(filepath.Join(out, "chalkos.raw"), 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	defer esp.Close()
	files, err := image.ListESP(esp, "/EFI/*/*.EFI")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/EFI/BOOT/BOOTX64.EFI", "/EFI/Linux/chalkos_1.efi"}; !reflect.DeepEqual(files, want) {
		t.Errorf("the ESP holds %q, want %q", files, want)
	}
}

// TestDirectoryKeepsTheWholeContract pulls an image whose contract holds every optional file
// into a directory whose contract reads as the built one, and finds the image there on a second
// pull.
func TestDirectoryKeepsTheWholeContract(t *testing.T) {
	built := buildImage(t, "a")
	for _, name := range []string{"flavor-facts.json", "orchestration.json", "hooks.json", "secrets.json"} {
		if err := os.WriteFile(filepath.Join(built, name), []byte(`{"file": "`+name+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ref := ocitest.Registry(t) + "/lab/node-metal:v1"
	ocitest.PushDirectory(t, built, ref)
	out := filepath.Join(t.TempDir(), "node-metal")
	if _, err := imagepull.Directory(context.Background(), ref, out, ocitest.Source(t, ref)); err != nil {
		t.Fatal(err)
	}
	got, err := ociimage.ReadContractDir(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ociimage.ReadContractDir(built)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the pulled contract is %+v, want %+v", got, want)
	}
	if p, err := imagepull.Directory(context.Background(), ref, out, ocitest.Source(t, ref)); err != nil || !p.Present {
		t.Errorf("pulling the same image again: %+v, %v, want it left as present", p, err)
	}
}

// TestDirectoryIsReproducible pulls the same image twice into the same raw disk image, byte for
// byte, whose disk GUID, ESP partition UUID and ESP volume ID are those systemd-repart gives an
// image's build.
func TestDirectoryIsReproducible(t *testing.T) {
	ref := ocitest.Registry(t) + "/lab/node-metal:v1"
	ocitest.PushDirectory(t, buildImage(t, "a"), ref)
	var sums [2][32]byte
	var raw string
	for i := range sums {
		out := filepath.Join(t.TempDir(), "node-metal")
		if _, err := imagepull.Directory(context.Background(), ref, out, ocitest.Source(t, ref)); err != nil {
			t.Fatal(err)
		}
		raw = filepath.Join(out, "chalkos.raw")
		data, err := os.ReadFile(raw)
		if err != nil {
			t.Fatal(err)
		}
		sums[i] = sha256.Sum256(data)
	}
	if sums[0] != sums[1] {
		t.Errorf("two pulls of the same image wrote chalkos.raw of SHA-256 %x and %x", sums[0], sums[1])
	}

	imagetest.NeedTools(t, "sfdisk")
	dump, err := exec.Command("sfdisk", "--dump", raw).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"label-id: B581FEF7-24ED-4F31-990B-099EC86BBA03", "uuid=DAC4058A-2FC0-4808-A7EF-B8B4501C00CE, name=\"esp\""} {
		if !strings.Contains(string(dump), want) {
			t.Errorf("sfdisk --dump prints no %q:\n%s", want, dump)
		}
	}
	// The test image's 4 MiB ESP is too small for FAT32, so its boot sector is FAT16's, which gives
	// a 16-bit FAT size and the volume ID at 0x27.
	data, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	boot := data[1<<20 : 1<<20+512]
	if binary.LittleEndian.Uint16(boot[0x16:]) == 0 {
		t.Fatal("the test image's ESP is FAT32, whose volume ID the test does not read")
	}
	if id := binary.LittleEndian.Uint32(boot[0x27:]); id != 0x793a442b {
		t.Errorf("the ESP's volume ID is %08X, not repart's 793A442B", id)
	}
}

// TestLayoutKeepsTheDigest pulls an image by tag into the OCI layout of its manifest, which reads
// as the image of the digest pushed, and pushes it, as chalkbuild push does, to the same digest.
func TestLayoutKeepsTheDigest(t *testing.T) {
	host := ocitest.Registry(t)
	pinned := ocitest.PushDirectory(t, buildImage(t, "a"), host+"/lab/node-metal:v1")
	out := filepath.Join(t.TempDir(), "node-metal")

	p, err := imagepull.Layout(context.Background(), host+"/lab/node-metal:v1", out, ocitest.Source(t, host+"/lab/node-metal:v1"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Reference != pinned {
		t.Errorf("pulled %s, want %s", p.Reference, pinned)
	}
	ms := ocitest.ReadLayout(t, out)
	if d, _ := ms.Root.Digest(); host+"/lab/node-metal@"+d.String() != pinned {
		t.Errorf("the layout holds %s, want %s", d, pinned)
	}
	pushed, err := ociimage.Push(context.Background(), ms, host+"/site/node-metal:v1", ocitest.Source(t, host+"/site/node-metal:v1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, digest, _ := strings.Cut(pinned, "@"); pushed != host+"/site/node-metal@"+digest {
		t.Errorf("pushing the layout gave %s, want the digest of %s", pushed, pinned)
	}
}

// TestPullRefusesACorruptedLayer refuses a store layer the registry serves with other bytes than
// its digest names, and leaves no directory behind.
func TestPullRefusesACorruptedLayer(t *testing.T) {
	built := buildImage(t, "a")
	img, closeImage, err := ociimage.FromDirectory(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	store, err := ociimage.Layer(img, ociimage.StoreType)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := store.Digest()
	host := ocitest.RegistryWith(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/blobs/"+digest.String()) {
			return false
		}
		rc, _ := store.Compressed()
		data, _ := io.ReadAll(rc)
		rc.Close()
		data[0] ^= 0xff
		w.Header().Set("Docker-Content-Digest", digest.String())
		w.Write(data)
		return true
	})
	ref := host + "/lab/node-metal:v1"
	ocitest.Push(t, img, ref)
	for name, pull := range map[string]func(context.Context, string, string, ociimage.Source) (imagepull.Pulled, error){"directory": imagepull.Directory, "layout": imagepull.Layout} {
		parent := t.TempDir()
		_, err := pull(context.Background(), ref, filepath.Join(parent, "out"), ocitest.Source(t, ref))
		if err == nil || !strings.Contains(err.Error(), digest.Hex) {
			t.Errorf("%s: err = %v, want the store's digest refused", name, err)
		}
		assertEmpty(t, parent)
	}
}

// TestPullRefusesAStoreUnlikeItsHashTree refuses an image whose store matches its digest but not
// its hash tree, as a node does.
func TestPullRefusesAStoreUnlikeItsHashTree(t *testing.T) {
	img, closeImage, err := ociimage.FromDirectory(context.Background(), buildImage(t, "a"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeImage()
	store, err := ociimage.Layer(img, ociimage.StoreType)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := store.Compressed()
	data, _ := io.ReadAll(rc)
	rc.Close()
	data[len(data)-1] ^= 0xff
	tampered, err := ociimage.Replace(img, ociimage.BytesBlob(ociimage.StoreType, data))
	if err != nil {
		t.Fatal(err)
	}
	ref := ocitest.Registry(t) + "/lab/node-metal:v1"
	ocitest.Push(t, tampered, ref)
	for name, pull := range map[string]func(context.Context, string, string, ociimage.Source) (imagepull.Pulled, error){"directory": imagepull.Directory, "layout": imagepull.Layout} {
		parent := t.TempDir()
		_, err := pull(context.Background(), ref, filepath.Join(parent, "out"), ocitest.Source(t, ref))
		if err == nil || !strings.Contains(err.Error(), "its store does not match its hash tree") {
			t.Errorf("%s: err = %v, want the store refused", name, err)
		}
		assertEmpty(t, parent)
	}
}

// TestPullOverwritesNothing pulls into an empty directory, leaves a directory holding the image
// already as it is, and refuses one holding another image or anything else.
func TestPullOverwritesNothing(t *testing.T) {
	host := ocitest.Registry(t)
	ref := host + "/lab/node-metal:v1"
	ocitest.PushDirectory(t, buildImage(t, "a"), ref)
	other := ocitest.PushDirectory(t, buildImage(t, "b"), host+"/lab/node-metal:v2")
	ctx := context.Background()

	for name, pull := range map[string]func(context.Context, string, string, ociimage.Source) (imagepull.Pulled, error){"directory": imagepull.Directory, "layout": imagepull.Layout} {
		out := filepath.Join(t.TempDir(), "out")
		if err := os.Mkdir(out, 0o755); err != nil {
			t.Fatal(err)
		}
		if p, err := pull(ctx, ref, out, ocitest.Source(t, ref)); err != nil || p.Present {
			t.Fatalf("%s: pulling into an empty directory: %+v, %v", name, p, err)
		}
		if p, err := pull(ctx, ref, out, ocitest.Source(t, ref)); err != nil || !p.Present {
			t.Errorf("%s: pulling the same image again: %+v, %v, want it left as present", name, p, err)
		}
		_, digest, _ := strings.Cut(other, "@")
		if _, err := pull(ctx, host+"/lab/node-metal:v2", out, ocitest.Source(t, host+"/lab/node-metal:v2")); err == nil || !strings.Contains(err.Error(), "not "+digest) {
			t.Errorf("%s: pulling another image over it: %v", name, err)
		}

		busy := filepath.Join(t.TempDir(), "busy")
		if err := os.MkdirAll(busy, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(busy, "notes.txt"), []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := pull(ctx, ref, busy, ocitest.Source(t, ref)); err == nil || !strings.Contains(err.Error(), "is not empty and holds no image") {
			t.Errorf("%s: pulling into a directory of other files: %v", name, err)
		}
		if data, err := os.ReadFile(filepath.Join(busy, "notes.txt")); err != nil || !bytes.Equal(data, []byte("mine")) {
			t.Errorf("%s: the other files changed: %q, %v", name, data, err)
		}
	}
}

// assertEmpty fails unless dir is empty: a failed pull leaves neither its directory nor a
// temporary one.
func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 0 {
		t.Errorf("%s holds %v after a failed pull", dir, entries)
	}
}

// Each format's image pulls into an image directory that holds its contract, a raw disk for the
// disk format alone, and a second pull finds the image there.
func TestDirectoryEveryFormat(t *testing.T) {
	for _, fi := range ocitest.FormatImages(t) {
		t.Run(fi.Format.Name(), func(t *testing.T) {
			ref := ocitest.Registry(t) + "/x/" + fi.Format.Name() + ":v1"
			pinned := ocitest.PushManifests(t, fi.Image, ref)
			dir := filepath.Join(t.TempDir(), "pulled")
			p, err := imagepull.Directory(context.Background(), ref, dir, ocitest.Source(t, ref))
			if err != nil || p.Reference != pinned[0] || p.Header != fi.Image.Header || p.Present {
				t.Fatalf("Directory = %+v, %v", p, err)
			}
			got, err := ociimage.ReadContractDir(dir)
			if err != nil || !reflect.DeepEqual(got.Files(), fi.Image.Contract.Files()) {
				t.Errorf("contract = %v, %v", got.Files(), err)
			}
			if _, err := os.Stat(filepath.Join(dir, "chalkos.raw")); (err == nil) != (fi.Format == ociimage.DiskFormat) {
				t.Errorf("the pull of an image of the %s format wrote chalkos.raw: %v", fi.Format.Name(), err == nil)
			}
			if p, err := imagepull.Directory(context.Background(), ref, dir, ocitest.Source(t, ref)); err != nil || !p.Present {
				t.Errorf("second Directory = %+v, %v", p, err)
			}
		})
	}
}

// Each format's image pulls into a layout that holds every manifest of its format in order, and a
// second pull finds them there.
func TestLayoutEveryFormat(t *testing.T) {
	for _, fi := range ocitest.FormatImages(t) {
		t.Run(fi.Format.Name(), func(t *testing.T) {
			ref := ocitest.Registry(t) + "/x/" + fi.Format.Name() + ":v1"
			ocitest.PushManifests(t, fi.Image, ref)
			dir := filepath.Join(t.TempDir(), "pulled")
			if _, err := imagepull.Layout(context.Background(), ref, dir, ocitest.Source(t, ref)); err != nil {
				t.Fatal(err)
			}
			got := ocitest.ReadLayout(t, dir)
			gd, _ := got.Descriptors()
			wd, _ := fi.Image.Descriptors()
			if got.Format != fi.Format || !reflect.DeepEqual(gd, wd) {
				t.Errorf("layout = the %s format, %v; want %v", got.Format.Name(), gd, wd)
			}
			if p, err := imagepull.Layout(context.Background(), ref, dir, ocitest.Source(t, ref)); err != nil || !p.Present {
				t.Errorf("second Layout = %+v, %v", p, err)
			}
		})
	}
}

// A second pull finds a container image whose contract layer another tar tool wrote, with a
// directory entry and modification times, which Contract.Tar does not write byte for byte.
func TestDirectoryOfAContractOfAnotherTar(t *testing.T) {
	root := strings.Repeat("cd", 32)
	c := ocitest.ContainerContract(root)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "schemas/", Mode: 0o755, ModTime: time.Unix(1700000000, 0)})
	for name, data := range c.Files() {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: time.Unix(1700000000, 0)})
		tw.Write(data)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer := ociimage.BytesBlob(ociimage.ContractType, buf.Bytes())
	runnable := mutate.Annotations(ocitest.Plain(t), map[string]string{
		ociimage.FormatAnnotation: "container", ociimage.ContractAnnotation: layer.Digest.String(),
		ociimage.NameAnnotation: "lab-container", ociimage.RootHashAnnotation: root,
	}).(v1.Image)
	contract, err := ociimage.BuildContract(ocitest.ContainerHeader(root), nil, layer, ocitest.DescriptorOf(t, runnable))
	if err != nil {
		t.Fatal(err)
	}
	ref := ocitest.Registry(t) + "/x/lab-container:v1"
	ocitest.PushImages(t, ref, runnable, contract)
	dir := filepath.Join(t.TempDir(), "pulled")
	for i, present := range []bool{false, true} {
		if p, err := imagepull.Directory(context.Background(), ref, dir, ocitest.Source(t, ref)); err != nil || p.Present != present {
			t.Errorf("pull %d = %+v, %v", i+1, p, err)
		}
	}
}
