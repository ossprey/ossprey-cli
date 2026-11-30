package catalog

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// rootLock is a uv.lock whose project at "." was made from meta, its [package.metadata] tables.
func rootLock(meta string) string {
	return "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n" + meta
}

func dist(entries string) string {
	return rootLock("[package.metadata]\nrequires-dist = [\n" + entries + "]\n")
}

func TestCheckUVLock(t *testing.T) {
	const project = "[project]\nname = \"app\"\nversion = \"0.1.0\"\n"
	type want struct {
		project, dynamic bool
		extras, groups   []string
		floor            string
	}
	fresh := want{floor: "3.6"}
	stale := want{project: true, floor: "3.6"}
	tests := []struct {
		name, pyproject, lock string
		want                  want
	}{
		{
			name: "uv's own spelling of each requirement",
			pyproject: project + `dependencies = [
  "six",
  "Flask_Login >= 0.6 ; python_version >= '3.9'",
  "idna<4, >=2",
  "Requests[socks] ~= 2.31",
  "attrs (>=22.1)",
  "click @ https://files.example/click-8.1.7-py3-none-any.whl#sha256=abc",
]
`,
			// As uv 0.10.4 wrote it for the pyproject above: the URL loses its fragment.
			lock: dist(`    { name = "attrs", specifier = ">=22.1" },
    { name = "click", url = "https://files.example/click-8.1.7-py3-none-any.whl" },
    { name = "flask-login", marker = "python_full_version >= '3.9'", specifier = ">=0.6" },
    { name = "idna", specifier = ">=2,<4" },
    { name = "requests", extras = ["socks"], specifier = "~=2.31" },
    { name = "six" },
`),
			want: fresh,
		},
		{
			name:      "versions uv writes in PEP 440 normal form",
			pyproject: project + `dependencies = ["certifi>=2020.04.05", "attrs>=20.1.0-rc1", "six>=v1.0", "idna>=2.0-1", "packaging>=20.0dev", "click>=7.0c1", "pytz==2024.*"]` + "\n",
			lock: dist(`    { name = "attrs", specifier = ">=20.1.0rc1" },
    { name = "certifi", specifier = ">=2020.4.5" },
    { name = "click", specifier = ">=7.0rc1" },
    { name = "idna", specifier = ">=2.0.post1" },
    { name = "packaging", specifier = ">=20.0.dev0" },
    { name = "pytz", specifier = "==2024.*" },
    { name = "six", specifier = ">=1.0" },
`),
			want: fresh,
		},
		{name: "dependency added since the lock", pyproject: project + "dependencies = [\"six\", \"idna\"]\n", lock: dist("    { name = \"six\" },\n"), want: stale},
		{name: "specifier changed since the lock", pyproject: project + "dependencies = [\"six>=1.17\"]\n", lock: dist("    { name = \"six\" },\n"), want: stale},
		{name: "dependency removed since the lock", pyproject: project + "dependencies = [\"six\"]\n", lock: dist("    { name = \"idna\" },\n    { name = \"six\" },\n"), want: fresh},
		{name: "extra added to a dependency", pyproject: project + "dependencies = [\"requests[socks]>=2.31\"]\n", lock: dist("    { name = \"requests\", specifier = \">=2.31\" },\n"), want: stale},
		{
			name:      "extras as uv respells and reorders them",
			pyproject: project + "dependencies = [\"Requests[Use_Chardet_On_Py3,SOCKS]\"]\n",
			lock:      dist("    { name = \"requests\", extras = [\"use-chardet-on-py3\", \"socks\"] },\n"),
			want:      fresh,
		},
		{
			name:      "marker removed that kept the package out of the lock",
			pyproject: project + "dependencies = [\"tomli\"]\n",
			lock:      dist("    { name = \"tomli\", marker = \"python_full_version < '3.9'\" },\n"),
			want:      stale,
		},
		{
			name:      "optional dependencies as locked",
			pyproject: project + "dependencies = [\"six\"]\n\n[project.optional-dependencies]\nTest = [\"pytest>=7; python_version < '3.12'\", \"attrs\"]\n",
			lock: dist(`    { name = "attrs", marker = "extra == 'test'" },
    { name = "pytest", marker = "python_full_version < '3.12' and extra == 'test'", specifier = ">=7" },
    { name = "six" },
`),
			want: fresh,
		},
		{
			name:      "optional dependency added since the lock, reached through a group that installs the extra",
			pyproject: project + "dependencies = [\"six\"]\n\n[project.optional-dependencies]\ntest = [\"attrs\", \"rich\"]\n\n[dependency-groups]\ndev = [\"app[test]\"]\n",
			lock: dist(`    { name = "attrs", marker = "extra == 'test'" },
    { name = "six" },
]

[package.metadata.requires-dev]
dev = [{ name = "app", extras = ["test"] }`) + "\n",
			want: want{extras: []string{"test"}, floor: "3.6"},
		},
		{
			name:      "dependency moved from an extra to the main list",
			pyproject: project + "dependencies = [\"six\", \"rich\"]\n",
			lock:      dist("    { name = \"rich\", marker = \"extra == 'cli'\" },\n    { name = \"six\" },\n"),
			want:      stale,
		},
		{
			name:      "registry requirement now a direct URL",
			pyproject: project + "dependencies = [\"click @ https://files.example/click-9.0-py3-none-any.whl\"]\n",
			lock:      dist("    { name = \"click\" },\n"),
			want:      stale,
		},
		{
			name:      "direct URL changed since the lock",
			pyproject: project + "dependencies = [\"click @ https://files.example/click-9.0-py3-none-any.whl\"]\n",
			lock:      dist("    { name = \"click\", url = \"https://files.example/click-8.1.7-py3-none-any.whl\" },\n"),
			want:      stale,
		},
		{
			name:      "direct URL now a registry requirement",
			pyproject: project + "dependencies = [\"click\"]\n",
			lock:      dist("    { name = \"click\", url = \"https://files.example/click-8.1.7-py3-none-any.whl\" },\n"),
			want:      stale,
		},
		{
			name: "git, path, URL, workspace and index sources as locked",
			pyproject: project + `dependencies = ["six @ git+https://github.com/benjaminp/six@1.17.0", "rich", "lib", "a", "virt", "wheel", "torch>=2"]

[tool.uv.sources]
rich = { git = "https://github.com/Textualize/rich", tag = "v12.6.0" }
lib = { path = "./lib/", editable = true }
a = { workspace = true }
virt = { workspace = true }
wheel = { url = "https://files.example/wheel-0.45.1-py3-none-any.whl" }
torch = { index = "pytorch" }

[[tool.uv.index]]
name = "pytorch"
url = "https://download.pytorch.org/whl/cpu"
`,
			lock: dist(`    { name = "a", editable = "pkgs/a" },
    { name = "lib", editable = "lib" },
    { name = "rich", git = "https://github.com/Textualize/rich?tag=v12.6.0" },
    { name = "six", git = "https://github.com/benjaminp/six?rev=1.17.0" },
    { name = "torch", specifier = ">=2", index = "https://download.pytorch.org/whl/cpu/" },
    { name = "virt", virtual = "packages/virt" },
    { name = "wheel", url = "https://files.example/wheel-0.45.1-py3-none-any.whl" },
`),
			want: fresh,
		},
		{
			name:      "git tag bumped since the lock",
			pyproject: project + "dependencies = [\"rich\"]\n\n[tool.uv.sources]\nrich = { git = \"https://github.com/Textualize/rich\", tag = \"v13.7.0\" }\n",
			lock:      dist("    { name = \"rich\", git = \"https://github.com/Textualize/rich?tag=v12.6.0\" },\n"),
			want:      stale,
		},
		{
			name:      "PEP 508 git revision changed since the lock",
			pyproject: project + "dependencies = [\"six @ git+https://github.com/benjaminp/six@1.16.0\"]\n",
			lock:      dist("    { name = \"six\", git = \"https://github.com/benjaminp/six?rev=1.17.0\" },\n"),
			want:      stale,
		},
		{
			name:      "path source moved since the lock",
			pyproject: project + "dependencies = [\"foo\"]\n\n[tool.uv.sources]\nfoo = { path = \"wheels/b/foo-1.0-py3-none-any.whl\" }\n",
			lock:      dist("    { name = \"foo\", path = \"wheels/a/foo-1.0-py3-none-any.whl\" },\n"),
			want:      stale,
		},
		{
			name:      "registry requirement now from tool.uv.sources",
			pyproject: project + "dependencies = [\"lib\"]\n\n[tool.uv.sources]\nlib = { path = \"lib\" }\n",
			lock:      dist("    { name = \"lib\" },\n"),
			want:      stale,
		},
		{
			name:      "index named by a source the pyproject does not define",
			pyproject: project + "dependencies = [\"torch\"]\n\n[tool.uv.sources]\ntorch = { index = \"missing\" }\n",
			lock:      dist("    { name = \"torch\", index = \"https://download.pytorch.org/whl/cpu\" },\n"),
			want:      stale,
		},
		{
			name:      "file: reference, which this cannot compare",
			pyproject: project + "dependencies = [\"wheel @ file:///wheels/wheel-0.45.1-py3-none-any.whl\"]\n",
			lock:      dist("    { name = \"wheel\", path = \"/wheels/wheel-0.45.1-py3-none-any.whl\" },\n"),
			want:      stale,
		},
		{
			name:      "source scoped to a group leaves the project's requirement on the registry",
			pyproject: project + "dependencies = [\"idna\"]\n\n[dependency-groups]\ndev = [\"idna\"]\n\n[tool.uv.sources]\nidna = { url = \"https://files.example/idna-3.10-py3-none-any.whl\", group = \"dev\" }\n",
			lock: dist(`    { name = "idna" },
]

[package.metadata.requires-dev]
dev = [{ name = "idna", url = "https://files.example/idna-3.10-py3-none-any.whl" }`) + "\n",
			want: fresh,
		},
		{
			name:      "group as locked, its include-group expanded as uv records it",
			pyproject: project + "[dependency-groups]\ndev = [\"pytest >=7\", {include-group = \"lint\"}]\nlint = [\"ruff\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\", specifier = \">=7\" }, { name = \"ruff\" }]\nlint = [{ name = \"ruff\" }]\n"),
			want:      fresh,
		},
		{
			name:      "include-group added since the lock",
			pyproject: project + "[dependency-groups]\ndev = [\"six\", {include-group = \"lint\"}]\nlint = [\"idna\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"six\" }]\nlint = [{ name = \"idna\" }]\n"),
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "include-group cycle, which uv refuses, read as stale so uv says so",
			pyproject: project + "[dependency-groups]\na = [\"six\", {include-group = \"b\"}]\nb = [\"idna\", {include-group = \"a\"}]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\na = [{ name = \"idna\" }, { name = \"six\" }]\nb = [{ name = \"idna\" }, { name = \"six\" }]\n"),
			want:      want{groups: []string{"a", "b"}, floor: "3.6"},
		},
		{
			name:      "group entry added since the lock",
			pyproject: project + "[dependency-groups]\ndev = [\"pytest\", \"mypy\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }]\n"),
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "extra added to a group entry",
			pyproject: project + "[dependency-groups]\ndev = [\"coverage[toml]\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"coverage\" }]\n"),
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "group marker removed that kept the package out of the lock",
			pyproject: project + "[dependency-groups]\ndev = [\"requests\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"requests\", marker = \"python_full_version < '3'\" }]\n"),
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "legacy dev-dependency added since the lock",
			pyproject: project + "[tool.uv]\ndev-dependencies = [\"mypy\", \"black\"]\n",
			lock:      rootLock("[package.metadata]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"mypy\" }]\n"),
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "virtual workspace root as locked",
			pyproject: "[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\n\n[dependency-groups]\ndev = [\"pytest\"]\n",
			lock:      "version = 1\n\n[manifest]\nmembers = [\"a\"]\n\n[manifest.dependency-groups]\ndev = [{ name = \"pytest\" }]\n",
			want:      want{floor: "3.6"},
		},
		{
			name:      "virtual workspace root with a group entry added",
			pyproject: "[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\n\n[dependency-groups]\ndev = [\"pytest\", \"evil\"]\n",
			lock:      "version = 1\n\n[manifest]\nmembers = [\"a\"]\n\n[manifest.dependency-groups]\ndev = [{ name = \"pytest\" }]\n",
			want:      want{groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "override added since the lock",
			pyproject: project + "dependencies = [\"requests\"]\n\n[project.optional-dependencies]\ncli = [\"rich\"]\n\n[dependency-groups]\ndev = [\"pytest\"]\n\n[tool.uv]\noverride-dependencies = [\"requests==2.20.0\"]\n",
			lock: dist(`    { name = "requests" },
    { name = "rich", marker = "extra == 'cli'" },
]

[package.metadata.requires-dev]
dev = [{ name = "pytest" }`) + "\n",
			want: want{project: true, extras: []string{"cli"}, groups: []string{"dev"}, floor: "3.6"},
		},
		{
			name:      "override and constraint as locked",
			pyproject: project + "dependencies = [\"requests\"]\n\n[tool.uv]\noverride-dependencies = [\"urllib3==1.26.18\"]\nconstraint-dependencies = [\"idna<3.10\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\noverrides = [{ name = \"urllib3\", specifier = \"==1.26.18\" }]\nconstraints = [{ name = \"idna\", specifier = \"<3.10\" }]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"requests\" }]\n",
			want:      fresh,
		},
		{
			name:      "constraint added since the lock",
			pyproject: project + "dependencies = [\"requests\"]\n\n[tool.uv]\nconstraint-dependencies = [\"idna<3.10\"]\n",
			lock:      dist("    { name = \"requests\" },\n"),
			want:      stale,
		},
		{
			name:      "requires-python lowered since the lock",
			pyproject: project + "requires-python = \">=3.8\"\ndependencies = [\"anyio>=4\"]\n",
			lock:      dist("    { name = \"anyio\", specifier = \">=4\" },\n"),
			want:      want{project: true, floor: "3.8"},
		},
		{
			name:      "requires-python lowered to an exclusive bound, with a dependency for the Pythons it admits",
			pyproject: project + "requires-python = \">3.7\"\ndependencies = [\"anyio>=4\", \"importlib-resources; python_version < '3.10'\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.11\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"anyio\", specifier = \">=4\" }]\n",
			want:      want{project: true, floor: "3.7"},
		},
		{
			name:      "index source with its range changed since the lock",
			pyproject: project + "dependencies = [\"torch>=2.1\"]\n\n[tool.uv.sources]\ntorch = { index = \"pytorch\" }\n\n[[tool.uv.index]]\nname = \"pytorch\"\nurl = \"https://download.pytorch.org/whl/cpu\"\n",
			lock:      dist("    { name = \"torch\", specifier = \">=2\", index = \"https://download.pytorch.org/whl/cpu\" },\n"),
			want:      stale,
		},
		{
			name:      "URL and path sources, whose range uv drops from the lock",
			pyproject: project + "dependencies = [\"six>=1.17\", \"lib>=0.1\"]\n\n[tool.uv.sources]\nsix = { url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" }\nlib = { path = \"lib\" }\n",
			lock:      dist("    { name = \"lib\", directory = \"lib\" },\n    { name = \"six\", url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" },\n"),
			want:      fresh,
		},
		{
			name:      "requires-python with no lower bound, refreshed from the oldest Python uv targets",
			pyproject: project + "requires-python = \"<3.11\"\ndependencies = [\"six\", \"tomli; python_version < '3.9'\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.9, <3.11\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n",
			want:      want{project: true, floor: "3.6"},
		},
		{
			name:      "compatible release respelled with a trailing zero, which uv reads as the same requirement",
			pyproject: project + "dependencies = [\"six~=1.16.0\"]\n",
			lock:      dist("    { name = \"six\", specifier = \"~=1.16\" },\n"),
			want:      fresh,
		},
		{
			name:      "requires-python above the lock's, as a workspace member narrows it",
			pyproject: project + "requires-python = \">=3.11\"\ndependencies = [\"anyio>=4\"]\n",
			lock:      dist("    { name = \"anyio\", specifier = \">=4\" },\n"),
			want:      want{floor: "3.11"},
		},
		{
			name:      "dependencies computed by the build backend",
			pyproject: project + "dynamic = [\"dependencies\"]\n",
			lock:      dist("    { name = \"six\" },\n"),
			want:      want{dynamic: true, floor: "3.6"},
		},
		{
			name:      "URL with a ';' uv reads as part of it, pointing at another file",
			pyproject: project + "dependencies = [\"requests @ https://files.example/a/requests-2.0.0-py3-none-any.whl;/../../b/requests-2.32.3-py3-none-any.whl\"]\n",
			lock:      dist("    { name = \"requests\", url = \"https://files.example/a/requests-2.0.0-py3-none-any.whl\" },\n"),
			want:      stale,
		},
		{
			name:      "URL followed by a marker, either spacing",
			pyproject: project + "dependencies = [\"requests @ https://files.example/requests-2.0.0-py3-none-any.whl; python_version >= '3.9'\", \"six @ https://files.example/six-1.17.0-py3-none-any.whl ; python_version >= '3.9'\"]\n",
			lock:      dist("    { name = \"requests\", url = \"https://files.example/requests-2.0.0-py3-none-any.whl\", marker = \"python_full_version >= '3.9'\" },\n    { name = \"six\", url = \"https://files.example/six-1.17.0-py3-none-any.whl\", marker = \"python_full_version >= '3.9'\" },\n"),
			want:      fresh,
		},
		{
			name:      "override removed since the lock",
			pyproject: project + "dependencies = [\"requests>=2.30\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\noverrides = [{ name = \"requests\", specifier = \"==2.0.0\" }]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"requests\", specifier = \">=2.30\" }]\n",
			want:      stale,
		},
		{
			name:      "constraint removed since the lock, which only widens what it satisfies",
			pyproject: project + "dependencies = [\"requests\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\nconstraints = [{ name = \"idna\", specifier = \"<3.10\" }]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"requests\" }]\n",
			want:      fresh,
		},
		{
			name:      "override and constraint on a package with a URL source, as locked",
			pyproject: project + "dependencies = [\"six\"]\n\n[tool.uv]\noverride-dependencies = [\"six>=1.16\"]\nconstraint-dependencies = [\"six<2\"]\n\n[tool.uv.sources]\nsix = { url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" }\n",
			lock:      "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\nconstraints = [{ name = \"six\", url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" }]\noverrides = [{ name = \"six\", url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" }]\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\", url = \"https://files.example/six-1.17.0-py2.py3-none-any.whl\" }]\n",
			want:      fresh,
		},
		{
			name:      "source list with complementary markers, as uv 0.10.4 locked it",
			pyproject: project + "dependencies = [\"six>=1.16\"]\n\n[[tool.uv.index]]\nname = \"pypi-a\"\nurl = \"https://pypi.org/simple\"\nexplicit = true\n\n[[tool.uv.index]]\nname = \"pypi-b\"\nurl = \"https://pypi.org/simple/\"\nexplicit = true\n\n[tool.uv.sources]\nsix = [\n  { index = \"pypi-a\", marker = \"sys_platform == 'linux'\" },\n  { index = \"pypi-b\", marker = \"sys_platform != 'linux'\" },\n]\n",
			lock:      dist("    { name = \"six\", marker = \"sys_platform != 'linux'\", specifier = \">=1.16\", index = \"https://pypi.org/simple/\" },\n    { name = \"six\", marker = \"sys_platform == 'linux'\", specifier = \">=1.16\", index = \"https://pypi.org/simple\" },\n"),
			want:      fresh,
		},
		{
			name:      "one marked source table, beside the complement uv adds",
			pyproject: project + "dependencies = [\"six>=1.16\"]\n\n[[tool.uv.index]]\nname = \"pypi-a\"\nurl = \"https://pypi.org/simple\"\nexplicit = true\n\n[tool.uv.sources]\nsix = { index = \"pypi-a\", marker = \"sys_platform == 'linux'\" }\n",
			lock:      dist("    { name = \"six\", marker = \"sys_platform != 'linux'\", specifier = \">=1.16\" },\n    { name = \"six\", marker = \"sys_platform == 'linux'\", specifier = \">=1.16\", index = \"https://pypi.org/simple\" },\n"),
			want:      fresh,
		},
		{
			name:      "marker added to a source since the lock, which then lacks uv's complement",
			pyproject: project + "dependencies = [\"six>=1.16\"]\n\n[[tool.uv.index]]\nname = \"pypi-a\"\nurl = \"https://pypi.org/simple\"\nexplicit = true\n\n[tool.uv.sources]\nsix = { index = \"pypi-a\", marker = \"sys_platform == 'linux'\" }\n",
			lock:      dist("    { name = \"six\", specifier = \">=1.16\", index = \"https://pypi.org/simple\" },\n"),
			want:      stale,
		},
		{
			name:      "marked requirements against a marked source, some meeting its marker and some not, as uv 0.10.4 locked lerobot",
			pyproject: project + "dependencies = [\"torchcodec>=0.3.0,<0.18.0; (sys_platform == 'linux' and platform_machine == 'x86_64') or (sys_platform == 'darwin' and platform_machine == 'arm64')\", \"torchcodec>=0.7.0,<0.18.0; sys_platform == 'win32'\"]\n\n[[tool.uv.index]]\nname = \"pytorch-cpu\"\nurl = \"https://download.pytorch.org/whl/cpu\"\nexplicit = true\n\n[tool.uv.sources]\ntorchcodec = [{ index = \"pytorch-cpu\", marker = \"sys_platform == 'linux'\" }]\n",
			lock:      dist("    { name = \"torchcodec\", marker = \"platform_machine == 'arm64' and sys_platform == 'darwin'\", specifier = \">=0.3.0,<0.18.0\" },\n    { name = \"torchcodec\", marker = \"platform_machine == 'x86_64' and sys_platform == 'linux'\", specifier = \">=0.3.0,<0.18.0\", index = \"https://download.pytorch.org/whl/cpu\" },\n    { name = \"torchcodec\", marker = \"sys_platform == 'win32'\", specifier = \">=0.7.0,<0.18.0\" },\n"),
			want:      fresh,
		},
		{
			name:      "source list scoped by extra, as locked",
			pyproject: project + "dependencies = []\n\n[project.optional-dependencies]\na = [\"six>=1.16\"]\nb = [\"six>=1.15\"]\n\n[[tool.uv.index]]\nname = \"pypi-a\"\nurl = \"https://pypi.org/simple\"\nexplicit = true\n\n[[tool.uv.index]]\nname = \"pypi-b\"\nurl = \"https://pypi.org/simple/\"\nexplicit = true\n\n[tool.uv.sources]\nsix = [\n  { index = \"pypi-a\", extra = \"a\" },\n  { index = \"pypi-b\", extra = \"b\" },\n]\n",
			lock:      dist("    { name = \"six\", marker = \"extra == 'a'\", specifier = \">=1.16\", index = \"https://pypi.org/simple\", conflict = { package = \"app\", extra = \"a\" } },\n    { name = \"six\", marker = \"extra == 'b'\", specifier = \">=1.15\", index = \"https://pypi.org/simple/\", conflict = { package = \"app\", extra = \"b\" } },\n"),
			want:      fresh,
		},
		{
			name:      "group with its own requires-python, which uv writes as a marker",
			pyproject: project + "dependencies = [\"six\"]\n\n[dependency-groups]\ndocs = [\"idna>=3\"]\n\n[tool.uv.dependency-groups]\ndocs = { requires-python = \">=3.11\" }\n",
			lock:      rootLock("[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n\n[package.metadata.requires-dev]\ndocs = [{ name = \"idna\", marker = \"python_full_version >= '3.11'\", specifier = \">=3\" }]\n"),
			want:      fresh,
		},
		{
			name:      "second package at '.' beside the real root",
			pyproject: project + "dependencies = [\"six\", \"evil\"]\n",
			lock:      dist("    { name = \"six\" },\n") + "\n[[package]]\nname = \"decoy\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"evil\" }, { name = \"six\" }]\n",
			want:      stale,
		},
		{
			name:      "no requires-python, with a lock written by a newer Python, which uv takes as its floor",
			pyproject: project + "dependencies = [\"six\"]\n",
			lock:      "version = 1\nrequires-python = \">=3.14\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n",
			want:      fresh,
		},
		{name: "project the lock does not hold", pyproject: project + "dependencies = [\"six\"]\n", lock: "version = 1\n", want: want{project: true, floor: "3.6"}},
		{name: "lock that does not parse", pyproject: project + "dependencies = [\"six\"]\n", lock: "[[[ not toml", want: want{project: true, floor: "3.6"}},
		{name: "lock that does not parse, for a range with no lower bound", pyproject: project + "requires-python = \"<3.11\"\ndependencies = [\"six\"]\n", lock: "[[[ not toml", want: want{project: true, floor: "3.6"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "pyproject.toml", tt.pyproject)
			writeFile(t, dir, "uv.lock", tt.lock)
			d := checkUVLock(dir, dir, false)
			got := want{project: d.project, dynamic: d.dynamic, extras: d.extras, groups: d.groups, floor: d.floor}
			if got.project != tt.want.project || got.dynamic != tt.want.dynamic || !slices.Equal(got.extras, tt.want.extras) || !slices.Equal(got.groups, tt.want.groups) || got.floor != tt.want.floor {
				t.Errorf("drift = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// A lock uv cannot export leaves every part of the pyproject to resolve.
func TestCheckUVLockAllReportsEveryPart(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six\"]\n\n[project.optional-dependencies]\ncli = [\"rich\"]\n\n[dependency-groups]\ndev = [\"pytest\"]\n")
	writeFile(t, dir, "uv.lock", dist("    { name = \"rich\", marker = \"extra == 'cli'\" },\n    { name = \"six\" },\n]\n\n[package.metadata.requires-dev]\ndev = [{ name = \"pytest\" }")+"\n")
	if d := checkUVLock(dir, dir, false); d.stale() {
		t.Fatalf("a current lock read as stale: %+v", d)
	}
	d := checkUVLock(dir, dir, true)
	if !d.project || !slices.Equal(d.extras, []string{"cli"}) || !slices.Equal(d.groups, []string{"dev"}) {
		t.Errorf("all = %+v, want the dependencies, extra cli and group dev", d)
	}
}

func TestPlainRequirement(t *testing.T) {
	for r, want := range map[string]bool{
		"urllib3==1.26.18":                                    true,
		"requests[socks]>=2 ; python_version<'3.12'":          true,
		"foo @ https://files.example/foo.whl":                 true,
		"--index-url https://evil.example":                    false,
		"-r /etc/passwd":                                      false,
		"six\n--index-url https://evil.example":               false,
		"foo @ https://evil.example/${AWS_SECRET_ACCESS_KEY}": false,
		"six \\": false,
		"":       false,
	} {
		if got := plainRequirement(r); got != want {
			t.Errorf("plainRequirement(%q) = %v, want %v", r, got, want)
		}
	}
}

func TestSelfReference(t *testing.T) {
	groups := map[string][]string{"dev": {"App[Test] ; python_version >= '3.9'", "pytest"}, "docs": {"app[docs,test]"}}
	if got, in := selfReference("app", groups); got != "app[docs,test]" || !slices.Equal(in, []string{"dev", "docs"}) {
		t.Errorf("selfReference = %q in %v, want app[docs,test] in [dev docs]", got, in)
	}
	if got, in := selfReference("app", map[string][]string{"dev": {"pytest"}}); got != "" || in != nil {
		t.Errorf("selfReference with none = %q in %v", got, in)
	}
	if args, _ := pinFiles(t.TempDir(), t.TempDir(), uvDrift{self: "app[test]"}); len(args) != 0 {
		t.Errorf("a project with dynamic metadata was named by path: %v", args)
	}
	dir := t.TempDir()
	args, skipped := pinFiles(t.TempDir(), dir, uvDrift{self: "app[test]", static: true})
	if skipped != 0 || len(args) != 2 || args[0] != "--overrides" {
		t.Fatalf("pinFiles = %v, %d", args, skipped)
	}
	if data, _ := os.ReadFile(args[1]); !strings.HasPrefix(string(data), "app[test] @ file://") || !strings.Contains(string(data), filepath.ToSlash(dir)) {
		t.Errorf("override file = %q", data)
	}
}

// uv prints progress above its report, so the stale-lock warning quotes the "×" report and its cause, not the first line.
func TestUVDiagnostic(t *testing.T) {
	stderr := "   Updating https://github.com/Textualize/rich (v13.7.0)\n" +
		"    Updated https://github.com/Textualize/rich (fd981823)\n" +
		"  × Failed to download and build `rich @\n" +
		"  │ git+https://github.com/Textualize/rich@v13.7.0`\n" +
		"  ╰─▶ Building source distributions for `rich` is disabled\n"
	got, ok := uvDiagnostic(newToolError("uv", "/repo", stderr).detail)
	if want := "Failed to download and build `rich @ git+https://github.com/Textualize/rich@v13.7.0`: Building source distributions for `rich` is disabled"; !ok || got != want {
		t.Errorf("uvDiagnostic = %q, %v; want %q", got, ok, want)
	}
	got, _ = uvDiagnostic(newToolError("uv", "/repo", "  × No solution found when resolving dependencies:\n  ╰─▶ Because there is no version of evil and you require evil, we\n      can conclude that your requirements are unsatisfiable.\n").detail)
	if want := "No solution found when resolving dependencies: Because there is no version of evil and you require evil, we"; got != want {
		t.Errorf("uvDiagnostic = %q, want %q", got, want)
	}
	if _, ok := uvDiagnostic([]string{"error: boom"}); ok {
		t.Error("a plain error: line is left to summarize")
	}
}

func TestRequiresPythonFloor(t *testing.T) {
	for spec, want := range map[string]string{">3.7": "3.7", ">= 3.9": "3.9", ">3.7,<4": "3.7", ">=3.10.2": "3.10", "~=3.11": "3.11", "<4": "", "": ""} {
		if got := requiresPythonFloor(spec); got != want {
			t.Errorf("requiresPythonFloor(%q) = %q, want %q", spec, got, want)
		}
	}
}

func TestBuildable(t *testing.T) {
	const project = "[project]\nname = \"app\"\nversion = \"0.1.0\"\n"
	for _, tc := range []struct{ name, pyproject, want string }{
		{"registry, index and URL sources", project + "dependencies = [\"six\", \"torch\", \"click @ https://files.example/click.whl\"]\n\n[tool.uv.sources]\ntorch = { index = \"pytorch\" }\nsix = { url = \"https://files.example/six.whl\" }\n", ""},
		{"archive path source and file reference", project + "dependencies = [\"foo\", \"bar @ file:///wheels/bar-1.0-py3-none-any.whl\"]\n\n[tool.uv.sources]\nfoo = { path = \"wheels/foo-1.0-py3-none-any.whl\" }\n", ""},
		{"editable path source", project + "dependencies = [\"lib\"]\n\n[tool.uv.sources]\nlib = { path = \"../lib\", editable = true }\n", "a path source (lib)"},
		{"workspace member", project + "dependencies = [\"member\"]\n\n[tool.uv.sources]\nmember = { workspace = true }\n", "a workspace source (member)"},
		{"git source in a list", project + "dependencies = [\"rich\"]\n\n[tool.uv.sources]\nrich = [{ git = \"https://github.com/Textualize/rich\", marker = \"sys_platform == 'linux'\" }]\n", "a git source (rich)"},
		{"file direct reference in a group", project + "[dependency-groups]\ndev = [\"lib @ file:///src/lib\"]\n", "a direct reference (lib)"},
		{"git direct reference", project + "dependencies = [\"six @ git+https://github.com/benjaminp/six@1.17.0\"]\n", "a direct reference (six)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "pyproject.toml", tc.pyproject)
			var p uvProject
			data, _ := readTOML(filepath.Join(dir, "pyproject.toml"))
			if _, err := decodeTOML(data, &p); err != nil {
				t.Fatal(err)
			}
			if got := buildable(&p); got != tc.want {
				t.Errorf("buildable = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUVWorkspaceMember(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pyproject.toml", "[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\nexclude = [\"pkgs/standalone\"]\n")
	for m, want := range map[string]bool{"member": true, "standalone": false} {
		dir := filepath.Join(root, "pkgs", m)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if got := uvWorkspaceMember(dir); got != want {
			t.Errorf("uvWorkspaceMember(%s) = %v, want %v", m, got, want)
		}
	}
	if uvWorkspaceMember(root) {
		t.Error("the workspace root read as its own member")
	}
}

// A local dependency outside the scan whose pyproject changed after the lock is reported; one inside it is read by the scan itself.
func TestCheckUVLockLocalDependencyDrift(t *testing.T) {
	top := t.TempDir()
	app, lib := filepath.Join(top, "app"), filepath.Join(top, "lib")
	for _, d := range []string{app, lib} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, app, "pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"lib\"]\n\n[tool.uv.sources]\nlib = { path = \"../lib\", editable = true }\n")
	lock := dist("    { name = \"lib\", editable = \"../lib\" },\n") + "\n[[package]]\nname = \"lib\"\nversion = \"0.1.0\"\nsource = { editable = \"../lib\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"six\" }]\n"
	writeFile(t, app, "uv.lock", lock)

	writeFile(t, lib, "pyproject.toml", "[project]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"six\"]\n")
	if d := checkUVLock(app, app, false); len(d.localDrift) != 0 || d.stale() {
		t.Errorf("a current local dependency read as drifted: %+v", d)
	}
	writeFile(t, lib, "pyproject.toml", "[project]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"six\", \"idna\"]\n")
	if d := checkUVLock(app, app, false); !slices.Equal(d.localDrift, []string{lib}) {
		t.Errorf("localDrift = %v, want [%s]", d.localDrift, lib)
	}
	if d := checkUVLock(app, top, false); len(d.localDrift) != 0 {
		t.Errorf("a local dependency inside the scan was reported: %v", d.localDrift)
	}
}

// Groups that include one another are expanded once each, so a crafted pyproject cannot make the comparison cubic; a chain still expands in full.
func TestPyprojectGroupsExpandsEachGroupOnce(t *testing.T) {
	var b strings.Builder
	b.WriteString("[dependency-groups]\n")
	const n = 100
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "g%d = [\"pkg%d\"", i, i)
		if i+1 < n {
			fmt.Fprintf(&b, ", {include-group = \"g%d\"}", i+1)
		}
		b.WriteString("]\n")
	}
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "m%d = [\"x%d\"", i, i)
		for j := 0; j < n; j++ {
			if j != i {
				fmt.Fprintf(&b, ", {include-group = \"m%d\"}", j)
			}
		}
		b.WriteString("]\n")
	}
	var p uvProject
	if _, err := decodeTOML([]byte(b.String()), &p); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	groups := pyprojectGroups(&p)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("expanding %d groups took %s", 2*n, took)
	}
	if got := len(groups["g0"]); got != n {
		t.Errorf("g0 expanded to %d requirements, want %d", got, n)
	}
	if groups["m0"] != nil {
		t.Errorf("a group in an include cycle expanded to %d requirements, want nil", len(groups["m0"]))
	}
}

// A chain of groups each including the next would hold the square of its length; past maxGroupEntries every group reads as unreadable instead.
func TestPyprojectGroupsBoundsAChain(t *testing.T) {
	var b strings.Builder
	b.WriteString("[dependency-groups]\n")
	const n = 20000
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "g%d = [\"p%d\"", i, i)
		if i+1 < n {
			fmt.Fprintf(&b, ", {include-group = \"g%d\"}", i+1)
		}
		b.WriteString("]\n")
	}
	if b.Len() > maxManifestBytes {
		t.Fatalf("fixture is %d bytes, over the %d a scan reads", b.Len(), maxManifestBytes)
	}
	var p uvProject
	if _, err := decodeTOML([]byte(b.String()), &p); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	groups := pyprojectGroups(&p)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("expanding a %d-group chain took %s", n, took)
	}
	for g, reqs := range groups {
		if reqs != nil {
			t.Fatalf("group %s expanded to %d requirements past the bound", g, len(reqs))
		}
	}
}
