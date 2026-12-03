package catalog

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/ossprey/ossprey-cli/internal/trust"
	"github.com/ossprey/ossprey-cli/internal/warn"
)

const sitePackages = "usr/local/lib/python3.12/site-packages/"

// imageLayers is a two-layer image: a Python base with one installed package,
// then a Node app with its own manifest, one installed module and a lockfile.
func imageLayers() [][][2]string {
	return [][][2]string{
		{
			{sitePackages + "requests-2.31.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n"},
			{sitePackages + "requests-2.31.0.dist-info/RECORD", ""},
			// An installed package's own requirements file is its development
			// tree, not something installed in the image.
			{sitePackages + "somepkg/requirements.txt", "notinstalled==9.9.9\n"},
		},
		{
			{"app/package.json", `{"name":"my-private-app","version":"1.0.0","dependencies":{"left-pad":"^1.3.0"}}`},
			{"app/node_modules/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`},
			// A module-format marker inside a package is not a package.
			{"app/node_modules/left-pad/dist/package.json", `{"type":"commonjs"}`},
			{"app/node_modules/@acme/util/package.json", `{"name":"@acme/util","version":"2.0.0"}`},
			// Syft truncates this pin to 1.0.0; requirementPins restores it.
			{"app/requirements.txt", "flask==3.0.0\nprerel==1.0.0-beta.1\n"},
			// lockfileVersion 1 nests what npm could not hoist; syft reads only the top level.
			{"app/package-lock.json", `{"lockfileVersion":1,"dependencies":{"is-odd":{"version":"3.0.1","resolved":"https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz","dependencies":{"is-number":{"version":"6.0.0"}}},"is-number":{"version":"7.0.0"}}}`},
			// syft never globs a shrinkwrap; its workspace member is the project's own code.
			{"shrink/npm-shrinkwrap.json", `{"lockfileVersion":3,"packages":{"":{"name":"shrink-app","version":"1.0.0"},"packages/member":{"name":"member","version":"1.0.0"},"node_modules/ms":{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}}}`},
			// The root project and a linked workspace member are not published;
			// chalk, recorded with no "resolved", is still a registry dependency.
			{"ws/package-lock.json", `{"name":"ws-root","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"ws-root","version":"1.0.0"},"packages/lib":{"name":"ws-lib","version":"2.0.0"},"node_modules/ws-lib":{"resolved":"packages/lib","link":true},"node_modules/chalk":{"version":"5.3.0"}}}`},
			{"berry/yarn.lock", "__metadata:\n  version: 6\n\n\"berry-app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"berry-app@workspace:.\"\n  languageName: unknown\n  linkType: soft\n"},
			// A lockfile elsewhere naming the installed requests on a trusted
			// index says nothing about where the installed copy came from.
			{"other/uv.lock", "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://internal.example/simple\" }\n\n[[package]]\nname = \"internalpkg\"\nversion = \"1.0.0\"\nsource = { registry = \"https://internal.example/simple\" }\n"},
			// The image's cargo configuration is not read, so no crate is trusted by registry.
			{"rs/Cargo.lock", "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://internal.example/cargo-index\"\n"},
		},
	}
}

// fixtureComponents is what the fixture image catalogues to.
var fixtureComponents = []string{
	"cargo:serde@1.0.200",
	"npm:@acme/util@2.0.0", "npm:chalk@5.3.0", "npm:is-number@6.0.0", "npm:is-number@7.0.0",
	"npm:is-odd@3.0.1", "npm:left-pad@1.3.0", "npm:ms@2.1.3",
	"pypi:flask@3.0.0", "pypi:internalpkg@1.0.0", "pypi:prerel@1.0.0-beta.1", "pypi:requests@2.31.0",
}

// buildImage assembles imageLayers into an image with no daemon or registry.
func buildImage(t *testing.T) v1.Image {
	t.Helper()
	img := empty.Image
	for _, files := range imageLayers() {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, f := range files {
			path, body := f[0], f[1]
			if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tw, body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
		if err != nil {
			t.Fatal(err)
		}
		if img, err = mutate.AppendLayers(img, layer); err != nil {
			t.Fatal(err)
		}
	}
	return img
}

// imageFixtureDir is t.TempDir for an image the test reads. stereoscope
// v0.1.23 never closes the source a layer is read from (layer.go,
// uncompressedLayerCache) or the file its OCI archive provider opens, so on
// Windows the fixture stays locked and t.TempDir's cleanup fails the test.
// Removal is best effort for that reason; a GC first lets finalizers close
// what they can.
func imageFixtureDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ossprey-image-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		runtime.GC()
		if err := os.RemoveAll(dir); err != nil {
			t.Logf("leaving %s: %v", dir, err)
		}
	})
	return dir
}

// writeDockerArchive writes the fixture as a `docker save` tarball.
func writeDockerArchive(t *testing.T) string {
	t.Helper()
	path := filepath.Join(imageFixtureDir(t), "image.tar")
	tag, err := name.NewTag("ossprey/fixture:test")
	if err != nil {
		t.Fatal(err)
	}
	if err := tarball.WriteToFile(path, tag, buildImage(t)); err != nil {
		t.Fatal(err)
	}
	return path
}

func components(pkgs []Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p.Type+":"+p.Name+"@"+p.Version)
	}
	slices.Sort(out)
	return out
}

func TestCatalogImageReadsInstalledPackagesFromAnArchive(t *testing.T) {
	ctx := warn.NewContext(context.Background(), false)
	pkgs, info, err := CatalogImage(ctx, writeDockerArchive(t), ImageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := components(pkgs); !slices.Equal(got, fixtureComponents) {
		t.Fatalf("components = %v, want %v (the app's own package.json, a package's own requirements file and unpublished lock entries must not count)", got, fixtureComponents)
	}
	if info.Source == "" || info.ID == "" {
		t.Errorf("image info = %+v, want the provider and image id", info)
	}
	for _, p := range pkgs {
		if len(p.Layers) == 0 || !strings.HasPrefix(p.Layers[0], "sha256:") {
			t.Errorf("%s layers = %v, want the one layer it was installed in", p.Name, p.Layers)
		}
		if len(p.Locations) == 0 || !strings.HasPrefix(p.Locations[0], "/") {
			t.Errorf("%s locations = %v, want its absolute path in the image", p.Name, p.Locations)
		}
	}
}

func TestCatalogImageReadsAnOCILayoutDirectory(t *testing.T) {
	dir := imageFixtureDir(t)
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendImage(buildImage(t)); err != nil {
		t.Fatal(err)
	}
	// Detected from the path, and named explicitly: both read the layout.
	for _, src := range []string{"", ImageSourceOCIDir} {
		pkgs, _, err := CatalogImage(warn.NewContext(context.Background(), false), dir, ImageOptions{Source: src})
		if err != nil {
			t.Fatalf("source %q: %v", src, err)
		}
		if got := components(pkgs); !slices.Equal(got, fixtureComponents) {
			t.Errorf("source %q: components = %v, want %v", src, got, fixtureComponents)
		}
	}
}

func TestCatalogImageAppliesTrust(t *testing.T) {
	ctx := warn.NewContext(context.Background(), false)
	var registries []string
	for _, r := range []string{"https://internal.example/simple", "https://internal.example/cargo-index"} {
		n, err := trust.NormalizeRegistry(r)
		if err != nil {
			t.Fatal(err)
		}
		registries = append(registries, n)
	}
	policy := trust.Policy{NpmScopes: []string{"@acme"}, Registries: registries}
	pkgs, _, err := CatalogImage(ctx, writeDockerArchive(t), ImageOptions{Trust: policy})
	if err != nil {
		t.Fatal(err)
	}
	// Only the scope and the package whose every sighting names a trusted
	// index; not the installed requests, and not the crate.
	for _, p := range pkgs {
		if want := p.Name == "@acme/util" || p.Name == "internalpkg"; p.Trusted != want {
			t.Errorf("%s trusted = %v, want %v", p.Name, p.Trusted, want)
		}
	}
}

func TestCatalogImageRefusesAnUnknownSource(t *testing.T) {
	_, _, err := CatalogImage(context.Background(), "alpine:3", ImageOptions{Source: "tarball"})
	if !errors.Is(err, ErrImageSource) {
		t.Fatalf("err = %v, want ErrImageSource", err)
	}
}

func TestCatalogImageRefusesABadPlatform(t *testing.T) {
	_, _, err := CatalogImage(context.Background(), writeDockerArchive(t), ImageOptions{Platform: "not/a/platform/at/all"})
	if err == nil {
		t.Fatal("want an error for an unparseable platform")
	}
}

func TestCatalogImageRefusesAPlatformForALocalImage(t *testing.T) {
	archive := writeDockerArchive(t)
	for _, src := range []string{"", ImageSourceArchive, ImageSourceOCIDir} {
		_, _, err := CatalogImage(context.Background(), archive, ImageOptions{Source: src, Platform: "linux/arm64"})
		if !errors.Is(err, ErrImagePlatform) {
			t.Errorf("source %q: err = %v, want ErrImagePlatform", src, err)
		}
	}
}

func TestCatalogImageNamesAnImageNoProviderCouldRead(t *testing.T) {
	_, _, err := CatalogImage(context.Background(), filepath.Join(t.TempDir(), "missing.tar"), ImageOptions{Source: ImageSourceArchive})
	if err == nil || !strings.Contains(err.Error(), "could not read image") {
		t.Fatalf("err = %v, want one naming the image", err)
	}
}

func TestImageProvidersDetectByPath(t *testing.T) {
	archive := writeDockerArchive(t)
	cases := []struct {
		ref, src string
		want     []string
	}{
		{archive, "", []string{"docker-archive", "oci-archive"}},
		{t.TempDir(), "", []string{"oci-dir"}},
		{"example.invalid/app:1", "", []string{"docker", "podman", "oci-registry"}},
		{"example.invalid/app:1", ImageSourceRegistry, []string{"oci-registry"}},
		{"app:1", ImageSourceDocker, []string{"docker"}},
		{"app:1", ImageSourcePodman, []string{"podman"}},
		{archive, ImageSourceArchive, []string{"docker-archive", "oci-archive"}},
	}
	for _, c := range cases {
		ps, err := imageProviders(nil, c.ref, c.src, nil)
		if err != nil {
			t.Fatalf("%s %q: %v", c.ref, c.src, err)
		}
		var got []string
		for _, p := range ps {
			got = append(got, string(p.Name()))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("imageProviders(%q, %q) = %v, want %v", c.ref, c.src, got, c.want)
		}
	}
}

func TestInPackageSink(t *testing.T) {
	for p, want := range map[string]bool{
		"/usr/lib/python3/dist-packages/x/requirements.txt": true,
		"/app/node_modules/x/package-lock.json":             true,
		"/app/requirements.txt":                             false,
		"/app/poetry.lock":                                  false,
	} {
		if got := inPackageSink(p); got != want {
			t.Errorf("inPackageSink(%q) = %v, want %v", p, got, want)
		}
	}
}
