//go:build smoke

package smoke

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// writeImageArchive writes a one-layer `docker save` tarball holding one
// installed Python package and one installed npm module, so the image path
// is exercised with no daemon and no network.
func writeImageArchive(t *testing.T) string {
	t.Helper()
	files := map[string]string{
		"usr/local/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n",
		"app/node_modules/left-pad/package.json":                               `{"name":"left-pad","version":"1.3.0"}`,
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for path, body := range files {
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
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(path, name.MustParseReference("ossprey/smoke:test").(name.Tag), img); err != nil {
		t.Fatal(err)
	}
	return path
}

func runImageScan(t *testing.T, args ...string) runResult {
	t.Helper()
	cmd := exec.Command(binPath, append([]string{"scan"}, args...)...)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run ossprey: %v", err)
	}
	return runResult{stdout: stdout.String(), stderr: stderr.String(), exitCode: code}
}

func TestScanImageArchive(t *testing.T) {
	archive := writeImageArchive(t)

	r := runImageScan(t, "--image", archive, "--local")
	if r.exitCode != 0 {
		t.Fatalf("scan --image --local exit %d\nstderr: %s", r.exitCode, r.stderr)
	}
	var s struct {
		Env        map[string]any   `json:"env"`
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &s); err != nil {
		t.Fatalf("parse sbom: %v\n%s", err, r.stdout)
	}
	if s.Env["path"] != archive {
		t.Errorf("env.path = %v, want the image reference %s", s.Env["path"], archive)
	}
	var names []string
	for _, c := range s.Components {
		names = append(names, c["type"].(string)+":"+c["name"].(string)+"@"+c["version"].(string))
		if md, _ := c["metadata"].(map[string]any); md["layers"] == nil {
			t.Errorf("%v: no layers in metadata", c["name"])
		}
	}
	assertHas(t, names, "pypi:six@1.16.0")
	assertHas(t, names, "npm:left-pad@1.3.0")

	// Exit codes match a path scan: 0 clean, 1 malware.
	if r := runImageScan(t, "--image", archive, "--dry-run-safe"); r.exitCode != 0 {
		t.Errorf("--dry-run-safe exit %d, want 0\nstderr: %s", r.exitCode, r.stderr)
	}
	if r := runImageScan(t, "--image", archive, "--image-source", "archive", "--dry-run-malicious"); r.exitCode != 1 {
		t.Errorf("--dry-run-malicious exit %d, want 1\nstderr: %s", r.exitCode, r.stderr)
	}
	// An image that cannot be read is a scan error, never a verdict.
	if r := runImageScan(t, "--image", filepath.Join(t.TempDir(), "missing.tar"), "--image-source", "archive", "--dry-run-safe"); r.exitCode != 2 {
		t.Errorf("unreadable image exit %d, want 2\nstderr: %s", r.exitCode, r.stderr)
	}
}

// TestScanImageRegistry pulls a small public image; skipped under -short.
func TestScanImageRegistry(t *testing.T) {
	if testing.Short() {
		t.Skip("pulls from a public registry")
	}
	r := runImageScan(t, "--image", "docker.io/library/python:3.12-alpine", "--image-source", "registry", "--local")
	if r.exitCode != 0 {
		t.Fatalf("exit %d\nstderr: %s", r.exitCode, r.stderr)
	}
	assertContains(t, r.stdout, `"name": "pip"`)
}
