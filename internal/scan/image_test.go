package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/catalog"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

func TestImageProjectNamesTheRepository(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "app.tar")
	if err := os.WriteFile(archive, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"ghcr.io/ossprey/devcontainer:latest":      "ghcr.io/ossprey/devcontainer",
		"localhost:5000/app":                       "localhost:5000/app",
		"localhost:5000/app:1.2":                   "localhost:5000/app",
		"python:3.12-slim":                         "python",
		"alpine@sha256:" + strings.Repeat("a", 64): "alpine",
		archive: "app.tar",
	} {
		if got := imageProject(ref); got != want {
			t.Errorf("imageProject(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestRunNamesAnImageItCannotRead(t *testing.T) {
	_, err := Run(context.Background(), Options{Image: filepath.Join(t.TempDir(), "missing.tar"), ImageSource: catalog.ImageSourceArchive})
	if err == nil || !strings.Contains(err.Error(), "catalog image") {
		t.Fatalf("err = %v, want a catalog image error", err)
	}
}

func TestBuildSBOMRecordsImageLayers(t *testing.T) {
	sbom := buildSBOM(context.Background(), []catalog.Package{{
		Name: "requests", Version: "2.31.0", Type: "pypi",
		Locations: []string{"/usr/lib/python3/site-packages/requests-2.31.0.dist-info/METADATA"},
		Layers:    []string{"sha256:abc"},
	}}, ossbom.Environment{Path: "ghcr.io/ossprey/app:1"}, "ghcr.io/ossprey/app")
	if got := sbom.Env.Path; got != "ghcr.io/ossprey/app:1" {
		t.Errorf("env.path = %q, want the image reference", got)
	}
	if len(sbom.Components) != 1 {
		t.Fatalf("components = %+v", sbom.Components)
	}
	layers, _ := sbom.Components[0].Metadata["layers"].([]string)
	if len(layers) != 1 || layers[0] != "sha256:abc" {
		t.Errorf("metadata = %v, want the layer", sbom.Components[0].Metadata)
	}
}
