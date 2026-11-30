package catalog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"

	"github.com/ossprey/ossprey-cli/internal/warn"
)

var uvReqLine = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)==([^\s;]+)`)

// lookupUV returns the path to a *working* `uv`, and whether the host has one.
// Called once per scan by Catalog, which picks the Python resolver from it.
//
// The binary is run, not just found. Choosing uv is choosing *against* pip for
// the whole scan, so a uv that is on PATH but cannot execute — a stale shim, a
// wrong-architecture binary, a broken install — would otherwise fail every
// manifest with no fallback left, and leave those projects on direct
// dependencies alone. Mirrors findPython's probe.
//
// Resolution goes through lookTool, not exec.LookPath, so an ossprey shim at
// the front of PATH is skipped in favour of the real uv — running the shim
// would re-enter ossprey once per manifest until the resolve timeout fires.
func lookupUV(ctx context.Context) (string, bool) {
	path, err := lookTool("uv")
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, path, "--version").Run(); err != nil {
		return "", false
	}
	return path, true
}

// UVCataloger resolves transitive Python deps by invoking the `uv` CLI.
// Prefers `uv export` against uv.lock when present, falls back to
// `uv pip compile --universal pyproject.toml`. Mirrors v1's uv fallback.
//
// uv is the resolved path to the binary; Catalog builds this cataloger only
// when lookupUV found a working one.
type UVCataloger struct {
	root string
	uv   string
}

func NewUVCataloger(root, uv string) *UVCataloger { return &UVCataloger{root: root, uv: uv} }

func (c *UVCataloger) Name() string { return "ossprey-uv-cataloger" }

func (c *UVCataloger) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	cache, err := os.MkdirTemp("", "ossprey-uv-cache-")
	if err != nil {
		return nil, nil, fmt.Errorf("uv cache: %w", err)
	}
	defer os.RemoveAll(cache)

	// A uv.lock withBoundedLocks refused is gone from the resolver, so the project compiles from its manifest as one with no lock does.
	locked := map[string]bool{}
	if locks, err := resolver.FilesByGlob("**/uv.lock"); err == nil {
		for _, l := range locks {
			// uv reads a workspace member from its root's lock, so a lock left beside a member is not its lock: the member compiles from its manifest as every other member does.
			if dir := filepath.Dir(hostPath(c.root, l.RealPath)); !uvWorkspaceMember(dir) {
				locked[dir] = true
			}
		}
	}
	parse := func(absPath string, loc file.Location) ([]pkg.Package, error) {
		dir := filepath.Dir(absPath)
		pkgs, err := runUV(ctx, c.uv, cache, dir, uvArgsForPyProject(dir, locked[dir]), loc)
		if !locked[dir] {
			return pkgs, err
		}
		// A lock uv cannot export as written leaves the pyproject alone to read, so every part of it is resolved.
		if err != nil && ctx.Err() == nil {
			warn.Add(ctx, catalogerEntry("uv", relToRoot(c.root, err)))
		}
		return c.coverLockDrift(ctx, cache, dir, pkgs, loc, err != nil), nil
	}
	out, err := catalogByGlob(ctx, resolver, c.root, "**/pyproject.toml", "uv", parse)
	return out, nil, err
}

// maxRefreshParts bounds the resolves one stale lock may start, since a pyproject can declare any number of groups.
const maxRefreshParts = 32

// coverLockDrift adds what pyproject.toml declares that its uv.lock was not made from, since uv export --frozen reads only the lock; all treats every part as changed.
func (c *UVCataloger) coverLockDrift(ctx context.Context, cache, dir string, pkgs []pkg.Package, loc file.Location, all bool) []pkg.Package {
	d := checkUVLock(dir, c.root, all)
	rel := func(p string) string {
		if r, err := filepath.Rel(c.root, p); err == nil && filepath.IsLocal(r) {
			return r
		}
		return p
	}
	lock := rel(filepath.Join(dir, "uv.lock"))
	if d.dynamic {
		warn.Add(ctx, warn.Entry{
			Class: "uv:dynamic-lock",
			One:   fmt.Sprintf("uv: %s read as written: its project computes its dependencies when built, which a scan never does", lock),
			Many:  "uv: %d uv.lock files read as written: their projects compute their dependencies when built, which a scan never does",
			Item:  lock,
		})
	}
	for _, b := range d.localDrift {
		warn.Add(ctx, warn.Entry{
			Class: "uv:stale-local-dep",
			One:   fmt.Sprintf("uv: %s is older than %s, a local dependency outside the scan, whose new requirements are not covered (run uv lock)", lock, rel(filepath.Join(b, "pyproject.toml"))),
			Many:  "uv: %d local dependencies outside the scan declare requirements their uv.lock was not made from, which are not covered (OSSPREY_VERBOSE=1 lists them)",
			Item:  fmt.Sprintf("%s: %s", lock, b),
		})
	}
	if !d.stale() {
		return pkgs
	}
	// uv pip compile builds an editable or workspace directory even under --no-build, so a project that can reach one is never resolved here.
	if d.buildable != "" {
		state := "is older than pyproject.toml"
		if all {
			state = "could not be exported"
		}
		warn.Add(ctx, warn.Entry{
			Class: "uv:stale-lock-buildable",
			One:   fmt.Sprintf("uv: %s %s, which names %s that resolving it could build, so only the lock covers it (run uv lock)", lock, state, d.buildable),
			Many:  "uv: %d uv.lock files are out of date for projects naming sources that resolving them could build, so only the locks cover them (OSSPREY_VERBOSE=1 lists them)",
			Item:  fmt.Sprintf("%s: %s", lock, d.buildable),
		})
		return pkgs
	}
	pins, skipped := pinFiles(cache, dir, d)
	if skipped > 0 {
		warn.Add(ctx, warn.Entry{
			Class: "uv:pins-skipped",
			One:   fmt.Sprintf("uv: %s: %d override or constraint entries are not plain requirements, so the resolve beside the lock ignored them", lock, skipped),
			Many:  "uv: %d uv.lock projects have override or constraint entries that are not plain requirements, so the resolves beside their locks ignored them",
			Item:  lock,
		})
	}
	// One resolve per part, so parts the project declares in conflict, or one that fails, cost only their own coverage.
	if n := len(d.extras) + len(d.groups); n > maxRefreshParts {
		warn.Add(ctx, warn.Entry{
			Class: "uv:stale-lock-parts",
			One:   fmt.Sprintf("uv: %s is older than pyproject.toml in %d extras and groups, more than are resolved one by one, so only the lock covers them (run uv lock)", lock, n),
			Many:  "uv: %d uv.lock files are out of date in more extras and groups than are resolved one by one, so only the locks cover them (OSSPREY_VERBOSE=1 lists them)",
			Item:  lock,
		})
		d.extras, d.groups = nil, nil
	}
	type part struct{ kind, name string }
	var parts []part
	if d.project {
		parts = append(parts, part{})
	}
	for _, e := range d.extras {
		parts = append(parts, part{"extra", e})
	}
	for _, g := range d.groups {
		parts = append(parts, part{"group", g})
	}
	for _, pt := range parts {
		if pt.kind == "group" && !d.static && slices.Contains(d.selfGroups, pt.name) {
			warn.Add(ctx, warn.Entry{
				Class: "uv:stale-lock-buildable",
				One:   fmt.Sprintf("uv: %s is older than pyproject.toml, whose dependency group %q names the project itself, which would have to be built to read, so only the lock covers it (run uv lock)", lock, pt.name),
				Many:  "uv: %d uv.lock files are out of date for projects naming sources that resolving them could build, so only the locks cover them (OSSPREY_VERBOSE=1 lists them)",
				Item:  fmt.Sprintf("%s: dependency group %q names the project", lock, pt.name),
			})
			continue
		}
		fresh, err := runUV(ctx, c.uv, cache, dir, uvRefreshArgs(dir, d.floor, pt.kind, pt.name, pins), loc)
		// An older uv refuses the oldest Python a newer one targets, so the next oldest is tried.
		for i := 1; err != nil && d.unbounded && i < len(lowestUVPythons) && refusedPython(err, d.floor); i++ {
			d.floor = lowestUVPythons[i]
			fresh, err = runUV(ctx, c.uv, cache, dir, uvRefreshArgs(dir, d.floor, pt.kind, pt.name, pins), loc)
		}
		if err == nil {
			pkgs = mergePackages(pkgs, fresh)
			continue
		}
		if ctx.Err() != nil {
			break // past the deadline every part fails alike, and scan.Run says so once
		}
		what := "dependencies"
		switch pt.kind {
		case "extra":
			what = fmt.Sprintf("extra %q", pt.name)
		case "group":
			what = fmt.Sprintf("dependency group %q", pt.name)
		}
		cause := err.Error()
		var te *toolError
		if errors.As(err, &te) {
			cause = te.summary
			if d, ok := uvDiagnostic(te.detail); ok {
				cause = truncate(lowerFirst(d))
			}
		}
		e := catalogerEntry("uv", relToRoot(c.root, err))
		e.Class = "uv:stale-lock"
		e.One = fmt.Sprintf("uv: %s is older than pyproject.toml, whose %s could not be resolved (%s), so only the lock covers them", lock, what, cause)
		if all {
			e.One = fmt.Sprintf("uv: %s could not be exported, and pyproject.toml's %s could not be resolved (%s), so they are not covered", lock, what, cause)
		}
		e.Many = "uv: %d parts of pyproject.toml files newer than their uv.lock could not be resolved, so only the locks cover them (OSSPREY_VERBOSE=1 lists why)"
		e.Item = fmt.Sprintf("%s, %s: %s", lock, what, cause)
		warn.Add(ctx, e)
	}
	return pkgs
}

// uvArgsForPyProject picks the right uv invocation for a project dir.
// Prefers its uv.lock when the scan reads one (faster, deterministic), falls back to pip compile.
// --frozen keeps uv from checking the lock against the project, which builds it, running its setup.py or backend, and rewrites a stale lock.
func uvArgsForPyProject(dir string, locked bool) []string {
	if locked {
		return []string{
			"export",
			"--directory", dir,
			"--frozen",
			"--format", "requirements.txt",
			"--no-header",
			"--no-hashes",
			"--no-emit-project",
			"--no-progress",
		}
	}
	pyproject := filepath.Join(dir, "pyproject.toml")
	args := []string{"pip", "compile", "--universal", "--no-progress"}
	if floor := poetryPythonFloor(pyproject); floor != "" {
		args = append(args, "--python-version", floor)
	}
	return append(args, pyproject)
}

// poetryPythonFloor returns the minimum Python (as "major.minor") a Poetry
// project declares, for projects that carry no PEP 621 requires-python.
//
// `uv pip compile --universal` takes its Python floor from requires-python
// alone. A Poetry project states it as `[tool.poetry.dependencies] python =
// "^3.12"` instead, so uv falls back to its own default floor and a
// dependency requiring the project's real floor (e.g. Python>=3.12) comes back
// unsatisfiable, failing the whole manifest. "" leaves uv's behaviour as is:
// requires-python present, no Poetry python, or a constraint with no
// lower bound.
func poetryPythonFloor(path string) string {
	pp, err := readPyProject(path)
	if err != nil || pp == nil || pp.Project.RequiresPython != "" {
		return ""
	}
	spec, _ := pp.Tool.Poetry.Dependencies["python"].(string)
	return pythonConstraintFloor(spec)
}

var (
	pyFloorClause = regexp.MustCompile(`^(\^|~=|~|>=|==)?v?(\d+)\.(\d+)`)
	// Poetry allows whitespace after an operator ("< 4.0"); closing the gap
	// before splitting on spaces keeps each operator on its own version, so an
	// upper bound can never be read as a bare-version floor.
	pyOperatorGap = regexp.MustCompile(`([<>=!~^])\s+`)
)

// pythonConstraintFloor reads the lower bound out of a Poetry version
// constraint ("^3.12", "~3.11", ">=3.10,<4.0", "3.12.*", "^3.9 || ^3.11").
// With alternatives the lowest floor wins; if any alternative is unbounded
// below ("*", "<4", ">3.11"), the result is "" so uv is never constrained
// tighter than the project itself.
func pythonConstraintFloor(spec string) string {
	var best [2]int
	found := false
	spec = pyOperatorGap.ReplaceAllString(spec, "$1")
	for _, alt := range strings.Split(strings.ReplaceAll(spec, "||", "|"), "|") {
		var floor [2]int
		ok := false
		for _, clause := range strings.FieldsFunc(alt, func(r rune) bool { return r == ',' || r == ' ' }) {
			m := pyFloorClause.FindStringSubmatch(clause)
			if m == nil {
				continue
			}
			var v [2]int
			fmt.Sscan(m[2], &v[0])
			fmt.Sscan(m[3], &v[1])
			if !ok || v[0] > floor[0] || (v[0] == floor[0] && v[1] > floor[1]) {
				floor, ok = v, true
			}
		}
		if !ok {
			return ""
		}
		if !found || floor[0] < best[0] || (floor[0] == best[0] && floor[1] < best[1]) {
			best, found = floor, true
		}
	}
	if !found {
		return ""
	}
	return fmt.Sprintf("%d.%d", best[0], best[1])
}

func runUV(ctx context.Context, uv, cache, dir string, args []string, loc file.Location) ([]pkg.Package, error) {
	budget := resolverTimeout()
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	cmd := exec.CommandContext(ctx, uv, args...)
	cmd.Env = toolEnv("UV_CACHE_DIR=" + cache)
	cmd.WaitDelay = 5 * time.Second // the kill lands on uv, but Output still waits on pipes a PEP 517 build backend may hold
	stdout, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("uv %s: timed out after %s (raise OSSPREY_RESOLVE_TIMEOUT)", dir, budget)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, newToolError("uv", dir, string(ee.Stderr))
		}
		return nil, fmt.Errorf("uv %s: %w", dir, err)
	}
	return parseUVOutput(stdout, loc), nil
}

func parseUVOutput(out []byte, loc file.Location) []pkg.Package {
	seen := make(map[string]struct{})
	var pkgs []pkg.Package
	scan := bufio.NewScanner(bytes.NewReader(out))
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := uvReqLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := strings.ToLower(m[1])
		version := m[2]
		key := name + "@" + version
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		pkgs = append(pkgs, pkg.Package{
			Name:      name,
			Version:   version,
			Type:      pkg.PythonPkg,
			Locations: file.NewLocationSet(loc),
		})
	}
	return pkgs
}

// uvDiagnostic is uv's "×" report, its wrapped lines joined and its first "╰─▶" cause appended, since uv prints progress such as "Updating <git url>" above it.
func uvDiagnostic(lines []string) (string, bool) {
	start := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(strings.TrimSpace(l), "×") })
	if start < 0 {
		return "", false
	}
	head := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[start]), "×"))
	for _, l := range lines[start+1:] {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "│"); ok {
			head += " " + strings.TrimSpace(rest)
			continue
		}
		if rest, ok := strings.CutPrefix(l, "╰─▶"); ok {
			sep := ": "
			if strings.HasSuffix(head, ":") {
				sep = " "
			}
			head += sep + strings.TrimSpace(rest)
		}
		break
	}
	return head, head != ""
}
