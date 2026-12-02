package catalog

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/warn"
)

// rootLock is a uv.lock whose project sits at ".", with meta appended to its package.
func rootLock(meta string) string {
	return "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n" + meta
}

func TestUnlockedDeps(t *testing.T) {
	const project = "[project]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for _, tc := range []struct {
		name, pyproject, lock string
		missing               []string
		dynamic               bool
	}{
		{"current", project + "dependencies = [\"Six>=1\"]\n",
			rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\", specifier = \">=1\" }]\n"), nil, false},
		{"dependency added since the lock", project + "dependencies = [\"six\", \"idna[all]>=3 ; python_version < '3.12'\", \"rich @ https://example.com/rich.whl\"]\n",
			rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n"), []string{"idna", "rich"}, false},
		{"names compared as PyPI does", project + "dependencies = [\"Zope_Interface\", \"ruamel.yaml\"]\n",
			rootLock("[package.metadata]\nrequires-dist = [{ name = \"zope-interface\" }, { name = \"ruamel-yaml\" }]\n"), nil, false},
		{"extra added", project + "dependencies = [\"six\"]\n\n[project.optional-dependencies]\ntest = [\"pytest\"]\n",
			rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n"), []string{"pytest"}, false},
		{"group added", project + "\n[dependency-groups]\nlint = [\"ruff\"]\ndev = [\"mypy\", { include-group = \"lint\" }]\n",
			rootLock("[package.metadata.requires-dev]\ndev = [{ name = \"mypy\" }]\n"), []string{"ruff"}, false},
		{"tool.uv dev-dependencies", project + "\n[tool.uv]\ndev-dependencies = [\"pytest\"]\n",
			rootLock("[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }]\n"), nil, false},
		{"groups of a root with no project", "[dependency-groups]\ndocs = [\"sphinx\"]\n\n[tool.uv.workspace]\nmembers = [\"pkg\"]\n",
			"version = 1\nrevision = 3\n\n[manifest]\nmembers = [\"pkg\"]\n\n[manifest.dependency-groups]\ndocs = [{ name = \"sphinx\" }]\n", nil, false},
		{"another package's requirements do not count", project + "dependencies = [\"idna\"]\n",
			rootLock("") + "\n[[package]]\nname = \"lib\"\nversion = \"1.0\"\nsource = { editable = \"lib\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"idna\" }]\n", []string{"idna"}, false},
		{"dependencies the build computes", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndynamic = [\"dependencies\"]\n", rootLock(""), nil, true},
		{"lock that does not parse", project + "dependencies = [\"six\"]\n", "version = [[", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "pyproject.toml", tc.pyproject)
			writeFile(t, dir, "uv.lock", tc.lock)
			missing, dynamic := unlockedDeps(dir)
			if !slices.Equal(missing, tc.missing) || dynamic != tc.dynamic {
				t.Errorf("got %v dynamic=%v, want %v dynamic=%v", missing, dynamic, tc.missing, tc.dynamic)
			}
		})
	}
}

// uv reads a member from its workspace root's lock, so a stale lock left beside a member is not compared.
func TestUnlockedDepsSkipsAWorkspaceMembersLeftoverLock(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pyproject.toml", "[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\nexclude = [\"pkgs/standalone\"]\n")
	for m, want := range map[string][]string{"member": nil, "standalone": {"idna"}} {
		dir := filepath.Join(root, "pkgs", m)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"idna\"]\n")
		writeFile(t, dir, "uv.lock", rootLock(""))
		if got, _ := unlockedDeps(dir); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", m, got, want)
		}
	}
	if uvWorkspaceMember(root) {
		t.Error("the workspace root read as its own member")
	}
}

func TestWarnUnlockedDepsNamesWhatTheLockLacks(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\", \"b\", \"c\", \"d\", \"e\", \"f\", \"g\"]\n")
	writeFile(t, root, "uv.lock", rootLock(""))
	ctx := warn.NewContext(context.Background(), false)
	warnUnlockedDeps(ctx, root, root)
	out := warn.Drain(ctx)
	if !strings.Contains(out, "uv.lock is older than pyproject.toml, which lists a, b, c, d, e and 2 more") || !strings.Contains(out, "run uv lock") {
		t.Errorf("warning: %q", out)
	}

	writeFile(t, root, "uv.lock", rootLock("[package.metadata]\nrequires-dist = [{ name = \"a\" }, { name = \"b\" }, { name = \"c\" }, { name = \"d\" }, { name = \"e\" }, { name = \"f\" }, { name = \"g\" }]\n"))
	warnUnlockedDeps(ctx, root, root)
	if out := warn.Drain(ctx); out != "" {
		t.Errorf("current lock warned: %q", out)
	}
}
