//go:build !windows

package catalog

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/warn"
)

// A locked project is read from its lock as written: each part of the pyproject declared since is resolved beside it on its own, without a build, and the build backend never runs.
func TestUVLockDriftIsResolvedWithoutBuilding(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
	// Shell builtins only: PATH is this directory alone. A compile whose arguments hold $OSSPREY_TEST_UV_FAIL fails.
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n"+
		"if [ -n \"$OSSPREY_TEST_UV_FAIL\" ]; then case \"$*\" in *\"$OSSPREY_TEST_UV_FAIL\"*) echo 'error: No solution found when resolving dependencies' >&2; exit 1;; esac; fi\n"+
		"[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\n"+
		"case \"$*\" in *--group*) echo 'from-group==1.0.0';; *--extra*) echo 'from-extra==1.0.0';; *) echo 'from-compile==1.0.0';; esac\nexit 0\n")
	t.Setenv("PATH", bin)

	const project = "[project]\nname = \"app\"\nversion = \"0.1.0\"\n"
	sixLock := rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }]\n")
	for _, tc := range []struct {
		name, pyproject, fail string
		lock                  string // sixLock when empty
		want                  []string
		compiles              [][]string // what each refresh's arguments hold, in order
		warning               string
	}{
		{name: "lock made from the pyproject", pyproject: project + "dependencies = [\"six\"]\n[dependency-groups]\ndev = [\"pytest\"]\n",
			want: []string{"from-export"}},
		{name: "dependency added since the lock", pyproject: project + "dependencies = [\"six\", \"idna\"]\n[dependency-groups]\ndev = [\"pytest\"]\n",
			want:     []string{"from-compile", "from-export"},
			compiles: [][]string{{"--no-build", "--no-python-downloads", "--python-version 3.6", "pyproject.toml"}}},
		{name: "group entry added since the lock", pyproject: project + "requires-python = \">=3.10\"\ndependencies = [\"six\"]\n[dependency-groups]\ndev = [\"pytest\", \"mypy\"]\n",
			want:     []string{"from-export", "from-group"},
			compiles: [][]string{{"--no-build", "--python-version 3.10", "--group", "pyproject.toml:dev"}}},
		{name: "groups in conflict resolve apart", pyproject: project + "dependencies = [\"six\", \"idna\"]\n[dependency-groups]\na = [\"six==1.16.0\"]\nb = [\"six==1.17.0\"]\n", fail: "pyproject.toml:b",
			want:     []string{"from-compile", "from-export", "from-group"},
			compiles: [][]string{{"pyproject.toml"}, {"pyproject.toml:a"}, {"pyproject.toml:b"}},
			warning:  `uv.lock is older than pyproject.toml, whose dependency group "b" could not be resolved (no solution found when resolving dependencies)`},
		{name: "refresh that fails", pyproject: project + "dependencies = [\"six\", \"idna\"]\n", fail: "pyproject.toml",
			want:     []string{"from-export"},
			compiles: [][]string{{"pyproject.toml"}},
			warning:  "uv.lock is older than pyproject.toml, whose dependencies could not be resolved (no solution found when resolving dependencies)"},
		{name: "extra added since the lock", pyproject: project + "dependencies = [\"six\"]\n[project.optional-dependencies]\ncli = [\"rich\", \"attrs\"]\n[dependency-groups]\ndev = [\"pytest\"]\n",
			lock:     rootLock("[package.metadata]\nrequires-dist = [{ name = \"rich\", marker = \"extra == 'cli'\" }, { name = \"six\" }]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }]\n"),
			want:     []string{"from-export", "from-extra"},
			compiles: [][]string{{"--extra cli", "pyproject.toml"}}},
		{name: "override added since the lock is passed to every resolve", pyproject: project + "dependencies = [\"six\"]\n[dependency-groups]\ndev = [\"pytest\"]\n[tool.uv]\noverride-dependencies = [\"six==1.16.0\", \"--index-url https://evil.example\"]\n",
			want:     []string{"from-compile", "from-export", "from-group"},
			compiles: [][]string{{"--overrides", "pyproject.toml"}, {"--overrides", "pyproject.toml:dev"}},
			warning:  "1 override or constraint entries are not plain requirements"},
		{name: "lock uv cannot export", pyproject: project + "dependencies = [\"six\"]\n[dependency-groups]\ndev = [\"pytest\"]\n", fail: "--frozen",
			want:     []string{"from-compile", "from-group"},
			compiles: [][]string{{"pyproject.toml"}, {"pyproject.toml:dev"}},
			warning:  "uv: could not resolve"},
		{name: "dependencies computed by the build backend", pyproject: project + "dynamic = [\"dependencies\"]\n[dependency-groups]\ndev = [\"pytest\"]\n",
			want: []string{"from-export"}, warning: "uv.lock read as written: its project computes its dependencies when built"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(argsFile)
			t.Setenv("OSSPREY_TEST_UV_FAIL", tc.fail)
			dir := t.TempDir()
			writeFile(t, dir, "pyproject.toml", tc.pyproject)
			lock := tc.lock
			if lock == "" {
				lock = sixLock
			}
			writeFile(t, dir, "uv.lock", lock)
			ctx := warn.NewContext(context.Background(), false)
			pkgs, err := Catalog(ctx, dir, Options{SkipVersionLookup: true})
			if err != nil {
				t.Fatalf("Catalog: %v", err)
			}
			var names []string
			for _, p := range pkgs {
				if strings.HasPrefix(p.Name, "from-") {
					names = append(names, p.Name)
				}
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.want) {
				t.Errorf("uv resolved %v, want %v", names, tc.want)
			}

			data, _ := os.ReadFile(argsFile)
			var export string
			var compiles []string
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				switch {
				case strings.HasPrefix(line, "export "):
					export = line
				case strings.HasPrefix(line, "pip "):
					compiles = append(compiles, line)
				}
			}
			if !strings.Contains(export, "--frozen") {
				t.Errorf("uv export without --frozen: %q", export)
			}
			if len(compiles) != len(tc.compiles) {
				t.Fatalf("refreshes %q, want %d", compiles, len(tc.compiles))
			}
			for i, want := range tc.compiles {
				for _, a := range want {
					if !strings.Contains(compiles[i], a) {
						t.Errorf("refresh %q lacks %q", compiles[i], a)
					}
				}
				// The project's own resolve names the pyproject as its input, a group's names it only with --group.
				if group := slices.Contains(want, "--group") || strings.Contains(strings.Join(want, " "), "toml:"); !group && strings.Contains(compiles[i], "--group") {
					t.Errorf("project refresh %q resolves a group too", compiles[i])
				}
			}
			out := warn.Drain(ctx)
			if tc.warning == "" && strings.Contains(out, "uv.lock") {
				t.Errorf("unexpected warning: %s", out)
			}
			if !strings.Contains(out, tc.warning) {
				t.Errorf("warning %q missing from %q", tc.warning, out)
			}
		})
	}
}

// Past the scan deadline every refresh fails alike, and scan.Run says so once, so no part warns on its own.
func TestUVLockDriftIsQuietPastTheDeadline(t *testing.T) {
	bin := t.TempDir()
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\n"+
		"exec sleep 5\n")
	t.Setenv("PATH", bin+":/bin:/usr/bin")
	dir := t.TempDir()
	writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six\", \"idna\"]\n[dependency-groups]\ndev = [\"pytest\", \"mypy\"]\n")
	writeFile(t, dir, "uv.lock", rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }]\n"))
	ctx, cancel := context.WithTimeout(warn.NewContext(context.Background(), false), time.Second)
	defer cancel()
	if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	if out := warn.Drain(ctx); strings.Contains(out, "uv.lock") {
		t.Errorf("warned past the deadline: %s", out)
	}
}

// The real uv never runs a locked project's build backend for a scan, nor rewrites its lock; without --frozen it does both.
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
		name, project string
	}{
		{"dependencies computed by the backend", "version = \"0.1.0\"\ndynamic = [\"dependencies\"]\n"},
		{"dynamic version with a dependency added since the lock", "dynamic = [\"version\"]\ndependencies = [\"six\", \"idna\"]\n"},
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
			_ = warn.Drain(ctx)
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

// An out-of-date project that names an editable, workspace or git source is never resolved, since uv builds those under --no-build; the scan says so instead.
func TestUVLockDriftNeverResolvesWhatCouldBuild(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\necho 'from-compile==1.0.0'\n")
	t.Setenv("PATH", bin)
	top := t.TempDir()
	dir, lib := filepath.Join(top, "app"), filepath.Join(top, "lib")
	for _, d := range []string{dir, lib} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, lib, "pyproject.toml", "[project]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"six\", \"idna\"]\n")
	writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"lib\", \"attrs\"]\n\n[tool.uv.sources]\nlib = { path = \"../lib\", editable = true }\n")
	writeFile(t, dir, "uv.lock", rootLock("[package.metadata]\nrequires-dist = [{ name = \"lib\", editable = \"../lib\" }]\n")+
		"\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\nsource = { editable = \"../lib\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n")

	ctx := warn.NewContext(context.Background(), false)
	if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	data, _ := os.ReadFile(argsFile)
	if strings.Contains(string(data), "pip compile") {
		t.Errorf("resolved a project that names an editable source: %q", data)
	}
	out := warn.Drain(ctx)
	for _, want := range []string{"names a path source (lib) that resolving it could build", "a local dependency outside the scan"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning %q missing from %q", want, out)
		}
	}
}

// The real uv never runs a workspace member's build for a scan, even once the root's lock is out of date.
func TestUVLockDriftNeverBuildsAWorkspaceMember(t *testing.T) {
	if _, err := lookTool("uv"); err != nil {
		t.Skip("uv not on PATH")
	}
	t.Setenv("UV_OFFLINE", "1")
	t.Setenv("UV_NO_CONFIG", "1")
	t.Setenv("UV_PYTHON_DOWNLOADS", "never")
	dir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	member := filepath.Join(dir, "member")
	if err := os.MkdirAll(member, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, member, "pyproject.toml", "[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n\n[project]\nname = \"member\"\ndynamic = [\"version\"]\ndependencies = []\n")
	writeFile(t, member, "backend.py", fmt.Sprintf("open(%q, \"w\").write(\"ran\")\nraise SystemExit(\"backend ran\")\n", marker))
	writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"member\", \"six\"]\n\n[tool.uv.workspace]\nmembers = [\"member\"]\n\n[tool.uv.sources]\nmember = { workspace = true }\n")
	writeFile(t, dir, "uv.lock", "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nmembers = [\"app\", \"member\"]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"member\" }]\n\n[package.metadata]\nrequires-dist = [{ name = \"member\", editable = \"member\" }]\n\n[[package]]\nname = \"member\"\nsource = { editable = \"member\" }\n")

	ctx := warn.NewContext(context.Background(), false)
	if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	out := warn.Drain(ctx)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the scan ran a workspace member's build backend")
	}
	if !strings.Contains(out, "a workspace source (member)") {
		t.Errorf("no warning that the out-of-date lock was left unresolved: %q", out)
	}
}

// A workspace member's leftover uv.lock is not the one uv reads, so the member compiles from its manifest like every other member, and a dependency it adds is resolved.
func TestUVMemberLeftoverLockIsNotItsLock(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\necho 'from-compile==1.0.0'\n")
	t.Setenv("PATH", bin)
	root := t.TempDir()
	member := filepath.Join(root, "pkgs", "member")
	if err := os.MkdirAll(member, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "pyproject.toml", "[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\n")
	writeFile(t, member, "pyproject.toml", "[project]\nname = \"member\"\nversion = \"0.1.0\"\ndependencies = [\"six\", \"idna\"]\n")
	writeFile(t, member, "uv.lock", rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n"))

	ctx := warn.NewContext(context.Background(), false)
	if _, err := Catalog(ctx, root, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	_ = warn.Drain(ctx)
	data, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(data), "pip compile") || !strings.Contains(string(data), filepath.Join(member, "pyproject.toml")) {
		t.Errorf("the member was not compiled from its manifest: %q", data)
	}
	if strings.Contains(string(data), "export --directory "+member) {
		t.Errorf("the member's leftover lock was exported: %q", data)
	}
}

// A stale group naming the project itself is resolved through the project's directory only when uv reads it statically; one with dynamic metadata gets a warning, and its other parts still resolve.
func TestUVLockDriftNamesTheProjectOnlyWhenStatic(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\necho 'from-compile==1.0.0'\n")
	t.Setenv("PATH", bin)
	lock := rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"app\", extras = [\"test\"] }]\n")
	for _, tc := range []struct {
		name, version string
		groupResolved bool
	}{
		{"static project", "version = \"0.1.0\"", true},
		{"dynamic version", "dynamic = [\"version\"]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(argsFile)
			dir := t.TempDir()
			writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\n"+tc.version+"\ndependencies = [\"six\", \"idna\"]\n\n[project.optional-dependencies]\ntest = [\"attrs\"]\n\n[dependency-groups]\ndev = [\"app[test]\", \"pytest\"]\n")
			writeFile(t, dir, "uv.lock", lock)
			ctx := warn.NewContext(context.Background(), false)
			if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
				t.Fatalf("Catalog: %v", err)
			}
			out := warn.Drain(ctx)
			data, _ := os.ReadFile(argsFile)
			args := string(data)
			if !strings.Contains(args, "pip compile") || !strings.Contains(args, filepath.Join(dir, "pyproject.toml")+"\n") {
				t.Errorf("the project's dependencies were not resolved: %q", args)
			}
			if got := strings.Contains(args, "pyproject.toml:dev"); got != tc.groupResolved {
				t.Errorf("group resolved = %v, want %v: %q", got, tc.groupResolved, args)
			}
			if tc.groupResolved && !strings.Contains(args, "--overrides") {
				t.Errorf("the group's reference to the project was not sent to its directory: %q", args)
			}
			if warned := strings.Contains(out, `dependency group "dev" names the project itself`); warned == tc.groupResolved {
				t.Errorf("warning = %v, want %v: %q", warned, !tc.groupResolved, out)
			}
		})
	}
}

// A requires-python with no lower bound refreshes from 3.6, and from 3.7 on a uv that refuses 3.6.
func TestUVLockDriftFloorFallsBackForAnOlderUV(t *testing.T) {
	for _, tc := range []struct {
		name, refuse string
		want         []string
	}{
		{"uv that targets 3.6", "", []string{"--python-version 3.6"}},
		{"uv that refuses 3.6", "3.6", []string{"--python-version 3.6", "--python-version 3.7"}},
		{"another failure, in a directory whose name holds uv's words", "fail", []string{"--python-version 3.6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			argsFile := filepath.Join(t.TempDir(), "args")
			t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
			t.Setenv("OSSPREY_TEST_UV_REFUSE", tc.refuse)
			writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
				"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\n"+
				"if [ \"$OSSPREY_TEST_UV_REFUSE\" = fail ] && [ \"$1\" = pip ]; then for a; do last=$a; done; echo \"error: Failed to parse \\`$last\\`\" >&2; exit 1; fi\n"+
				"if [ -n \"$OSSPREY_TEST_UV_REFUSE\" ]; then case \"$*\" in *\"--python-version $OSSPREY_TEST_UV_REFUSE\"*) echo \"error: Invalid version request: Python <3.7 is not supported but $OSSPREY_TEST_UV_REFUSE was requested.\" >&2; exit 2;; esac; fi\n"+
				"echo 'from-compile==1.0.0'\n")
			t.Setenv("PATH", bin)
			dir := filepath.Join(t.TempDir(), "Python <3.7 is not supported but 3.6 was requested")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \"<3.11\"\ndependencies = [\"six\", \"enum34; python_version < '3.7'\"]\n")
			writeFile(t, dir, "uv.lock", "version = 1\nrequires-python = \"<3.11\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n")
			ctx := warn.NewContext(context.Background(), false)
			pkgs, err := Catalog(ctx, dir, Options{SkipVersionLookup: true})
			if err != nil {
				t.Fatalf("Catalog: %v", err)
			}
			out := warn.Drain(ctx)
			data, _ := os.ReadFile(argsFile)
			var compiles []string
			for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if strings.HasPrefix(l, "pip compile") {
					compiles = append(compiles, l)
				}
			}
			if len(compiles) != len(tc.want) {
				t.Fatalf("resolves %q, want %d", compiles, len(tc.want))
			}
			for i, w := range tc.want {
				if !strings.Contains(compiles[i], w) {
					t.Errorf("resolve %d %q lacks %q", i, compiles[i], w)
				}
			}
			resolved := false
			for _, p := range pkgs {
				resolved = resolved || p.Name == "from-compile"
			}
			if tc.refuse == "fail" {
				if resolved || !strings.Contains(out, "could not be resolved") {
					t.Errorf("an unrelated failure was not reported as one: %q", out)
				}
				return
			}
			if !resolved || strings.Contains(out, "uv.lock") {
				t.Errorf("the fallback did not resolve cleanly: %q", out)
			}
		})
	}
}

// The real uv never builds a project a stale group names, when its metadata is dynamic.
func TestUVLockDriftNeverBuildsTheProjectAGroupNames(t *testing.T) {
	if _, err := lookTool("uv"); err != nil {
		t.Skip("uv not on PATH")
	}
	t.Setenv("UV_OFFLINE", "1")
	t.Setenv("UV_NO_CONFIG", "1")
	t.Setenv("UV_PYTHON_DOWNLOADS", "never")
	dir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	writeFile(t, dir, "pyproject.toml", "[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n\n[project]\nname = \"app\"\ndynamic = [\"version\"]\nrequires-python = \">=3.9\"\ndependencies = []\n\n[project.optional-dependencies]\ntest = []\n\n[dependency-groups]\ndev = [\"app[test]\", \"six\"]\n")
	writeFile(t, dir, "backend.py", fmt.Sprintf("open(%q, \"w\").write(\"ran\")\nraise SystemExit(\"backend ran\")\n", marker))
	writeFile(t, dir, "uv.lock", "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"app\"\nsource = { editable = \".\" }\n\n[package.metadata]\nprovides-extras = [\"test\"]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"app\", extras = [\"test\"], editable = \".\" }]\n")
	ctx := warn.NewContext(context.Background(), false)
	if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	out := warn.Drain(ctx)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the scan ran the project's build backend")
	}
	if !strings.Contains(out, `dependency group "dev" names the project itself`) {
		t.Errorf("no warning for the group left unresolved: %q", out)
	}
}

// A stale lock in more extras and groups than are resolved one by one gets a warning for them, and its dependencies still resolve.
func TestUVLockDriftBoundsTheResolvesItStarts(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("OSSPREY_TEST_UV_ARGS", argsFile)
	writeScript(t, bin, "uv", "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { echo 'uv 0.5.0'; exit 0; }\n"+
		"echo \"$*\" >> \"$OSSPREY_TEST_UV_ARGS\"\n[ \"$1\" = export ] && { echo 'from-export==1.0.0'; exit 0; }\necho 'from-compile==1.0.0'\n")
	t.Setenv("PATH", bin)
	var groups strings.Builder
	groups.WriteString("[dependency-groups]\n")
	for i := 0; i <= maxRefreshParts; i++ {
		fmt.Fprintf(&groups, "g%d = [\"pkg%d\"]\n", i, i)
	}
	dir := t.TempDir()
	writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six\", \"idna\"]\n\n"+groups.String())
	writeFile(t, dir, "uv.lock", rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n"))
	ctx := warn.NewContext(context.Background(), false)
	if _, err := Catalog(ctx, dir, Options{SkipVersionLookup: true}); err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	out := warn.Drain(ctx)
	data, _ := os.ReadFile(argsFile)
	if n := strings.Count(string(data), "pip compile"); n != 1 || strings.Contains(string(data), "--group") {
		t.Errorf("want only the dependencies resolved, got %d resolves: %q", n, data)
	}
	if !strings.Contains(out, fmt.Sprintf("in %d extras and groups, more than are resolved one by one", maxRefreshParts+1)) {
		t.Errorf("no warning for the parts left unresolved: %q", out)
	}
}
