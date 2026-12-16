package deliver_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chalkos-dev/chalkos/pkg/ociimage"
	"github.com/chalkos-dev/chalkos/pkg/ociimage/ocitest"
	"github.com/chalkos-dev/chalkos/pkg/schema"
	"github.com/chalkos-dev/chalkos/pkg/sdk/deliver"
	"github.com/chalkos-dev/chalkos/pkg/sdk/deliver/delivertest"
)

// registryLab writes Lab's cluster files of the nodes named, whose image test-metal is pushed
// to a test registry that cluster.yaml allows plain HTTP to, and returns the path of their chalkos.yaml and the image's reference.
func registryLab(t *testing.T, nodes ...string) (path, ref string) {
	t.Helper()
	path = delivertest.Lab(t, nodes...)
	dir := filepath.Join(filepath.Dir(path), "images", "test-metal")
	delivertest.WriteFile(t, filepath.Join(dir, "repart.d", "00-esp.conf"), "[Partition]\nType=esp\n")
	ct, err := ociimage.ReadContractDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	md, err := schema.ParseMetadata(ct.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	ref = ocitest.Registry(t) + "/lab/test-metal:v1"
	ocitest.Push(t, ocitest.Image(t, ociimage.Header{ImageID: "chalkos", RootHash: md.RootHash, Architecture: "x86-64", Platform: md.Platform}, ct), ref)
	useRegistry(t, path, ref)
	return path, ref
}

// useRegistry rewrites the cluster files at path to name the image test-metal by ref, in a test
// registry the nodes reach over plain HTTP.
func useRegistry(t *testing.T, path, ref string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	delivertest.WriteFile(t, path, strings.Replace(string(data), "{source: {directory: images/test-metal}}", `{source: {oci: "`+ref+`"}}`, 1))
	shared := filepath.Join(filepath.Dir(path), "cluster.yaml")
	if data, err = os.ReadFile(shared); err != nil {
		t.Fatal(err)
	}
	host, _, _ := strings.Cut(ref, "/")
	delivertest.WriteFile(t, shared, string(data)+"---\napiVersion: oci.chalkos.dev/v1alpha1\nkind: Registry\nmetadata: {name: lab}\nspec: {host: \""+host+"\", insecure: true}\n")
}

// TestFleetContractOfAContainerImage reads the contract of a container image in a registry: the
// cluster files name its runnable image, and the contract is its referrer's.
func TestFleetContractOfAContainerImage(t *testing.T) {
	path := delivertest.Lab(t, "n1")
	ct, err := ociimage.ReadContractDir(filepath.Join(filepath.Dir(path), "images", "test-metal"))
	if err != nil {
		t.Fatal(err)
	}
	var md map[string]any
	if err := json.Unmarshal(ct.Metadata, &md); err != nil {
		t.Fatal(err)
	}
	md["platform"] = "container"
	if ct.Metadata, err = json.Marshal(md); err != nil {
		t.Fatal(err)
	}
	rootHash, _ := md["rootHash"].(string)
	name, _ := md["name"].(string)
	runnable := ocitest.Runnable(t, name, rootHash, ct)
	contract := ocitest.ContractArtifactOf(t, ociimage.Header{ImageID: "chalkos", RootHash: rootHash, Architecture: "x86-64", Platform: "container"}, ct, runnable)
	ref := ocitest.Registry(t) + "/lab/test-container:v1"
	ocitest.PushImages(t, ref, runnable, contract)
	useRegistry(t, path, ref)
	nc, err := delivertest.Load(t, path).Node("n1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := deliver.FleetContract(nil, nc, "container")
	if err != nil || c.Platform != "container" || c.Image == nil {
		t.Errorf("FleetContract = %+v, %v", c, err)
	}
}

// openRegistryImage opens the image registryLab's cluster files give the node.
func openRegistryImage(t *testing.T, cluster *deliver.Cluster, node string) *deliver.RegistryImage {
	t.Helper()
	nc, err := cluster.Config(node)
	if err != nil {
		t.Fatal(err)
	}
	img, err := deliver.OpenRegistryImage(nil, nc, false)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// TestRegistryImage reads a node's image in a registry: the node pulls it by its reference, and
// its contract is its contract layer's, built for its header's platform. Its name and platform
// make it an image a caller can give, as chalkctl upgrade --image gives a disk image.
func TestRegistryImage(t *testing.T) {
	path, ref := registryLab(t, "n1")
	fc := delivertest.Load(t, path)
	img := openRegistryImage(t, deliver.NewCluster(fc, nil, nil), "n1")
	if img.Source().GetOci().GetReference() != img.Origin() || !strings.HasPrefix(img.Origin(), strings.TrimSuffix(ref, ":v1")) {
		t.Errorf("source %v, origin %q", img.Source(), img.Origin())
	}
	if img.Contract().Platform != "metal" || img.Contract().Image == nil {
		t.Errorf("contract = %+v", img.Contract())
	}
	if img.Label() != deliver.ImageLabel(img.Origin(), img.Header().GetRootHash()) || img.Name() == "" {
		t.Errorf("label %q, name %q", img.Label(), img.Name())
	}
	if img.ImageName() != "test-metal" || img.Platform() != "metal" {
		t.Errorf("image name %q, platform %q", img.ImageName(), img.Platform())
	}
	if _, _, err := img.Stream(); err == nil {
		t.Error("a pulled image streams")
	}
}
