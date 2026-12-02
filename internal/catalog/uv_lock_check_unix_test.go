//go:build !windows

package catalog

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/warn"
)

// A locked project is read from its lock as written: the real uv never runs its build backend or rewrites the lock, and what the lock lacks gets a warning.
func TestUVExportNeverBuildsTheProject(t *testing.T) {
	if _, err := lookTool("uv"); err != nil {
		t.Skip("uv not on PATH")
	}
	// Offline, with no user config and no interpreter downloads: only the lock and the in-tree backend are in reach.
	t.Setenv("UV_OFFLINE", "1")
	t.Setenv("UV_NO_CONFIG", "1")
	t.Setenv("UV_PYTHON_DOWNLOADS", "never")
	const head = "[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n\n[project]\nname = \"app\"\nrequires-python = \">=3.9\"\n"
	for _, tc := range []struct {
		name, project, warns string
	}{
		{"dependencies computed by the backend", "version = \"0.1.0\"\ndynamic = [\"dependencies\"]\n", "read as written"},
		{"dynamic version with a dependency added since the lock", "dynamic = [\"version\"]\ndependencies = [\"six\", \"idna\"]\n", "which lists idna that the lock does not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(t.TempDir(), "ran")
			writeFile(t, dir, "pyproject.toml", head+tc.project)
			writeFile(t, dir, "backend.py", fmt.Sprintf("open(%q, \"w\").write(\"ran\")\nraise SystemExit(\"backend ran\")\n", marker))
			lock := rootLock("dependencies = [{ name = \"six\" }]\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n") +
				"\n[[package]]\nname = \"six\"\nversion = \"1.17.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
			writeFile(t, dir, "uv.lock", lock)

			ctx := warn.NewContext(context.Background(), false)
			pkgs, err := Catalog(ctx, dir, Options{SkipVersionLookup: true})
			if err != nil {
				t.Fatalf("Catalog: %v", err)
			}
			out := warn.Drain(ctx)
			if !strings.Contains(out, tc.warns) {
				t.Errorf("want a warning containing %q, got %q", tc.warns, out)
			}
			// syft reads the lock too, so only the absence of a resolve failure shows the export itself ran.
			if strings.Contains(out, "could not resolve") {
				t.Errorf("uv export failed: %q", out)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the scan ran the project's build backend")
			}
			if got, _ := os.ReadFile(filepath.Join(dir, "uv.lock")); !bytes.Equal(got, []byte(lock)) {
				t.Error("the scan rewrote uv.lock")
			}
			found := false
			for _, p := range pkgs {
				found = found || (p.Name == "six" && p.Version == "1.17.0")
			}
			if !found {
				t.Errorf("six@1.17.0 from the lock missing: %v", pkgs)
			}
		})
	}
}
