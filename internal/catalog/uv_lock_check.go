package catalog

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/bmatcuk/doublestar/v4"

	"github.com/ossprey/ossprey-cli/internal/warn"
)

// uvDeclared is what a pyproject.toml lists that uv records in its lock.
type uvDeclared struct {
	Project struct {
		Dynamic              []string            `toml:"dynamic"`
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		UV struct {
			DevDependencies []string `toml:"dev-dependencies"`
			Workspace       *struct {
				Members []string `toml:"members"`
				Exclude []string `toml:"exclude"`
			} `toml:"workspace"`
		} `toml:"uv"`
	} `toml:"tool"`
}

type uvLockName struct {
	Name string `toml:"name"`
}

// uvLockRecord is what a uv.lock records its project was made from.
type uvLockRecord struct {
	Manifest struct {
		DependencyGroups map[string][]uvLockName `toml:"dependency-groups"`
	} `toml:"manifest"`
	Package []struct {
		Source struct {
			Editable string `toml:"editable"`
			Virtual  string `toml:"virtual"`
		} `toml:"source"`
		Metadata struct {
			RequiresDist []uvLockName            `toml:"requires-dist"`
			RequiresDev  map[string][]uvLockName `toml:"requires-dev"`
		} `toml:"metadata"`
	} `toml:"package"`
}

// unlockedDeps returns the dependency names pyproject.toml lists that its uv.lock does not record, and whether the build computes the dependencies instead.
func unlockedDeps(dir string) (missing []string, dynamic bool) {
	// uv reads a workspace member from its root's lock, so a lock left beside a member says nothing.
	if uvWorkspaceMember(dir) {
		return nil, false
	}
	var p uvDeclared
	data, err := readTOML(filepath.Join(dir, "pyproject.toml"))
	if err != nil {
		return nil, false
	}
	if _, err := decodeTOML(data, &p); err != nil {
		return nil, false
	}
	var lock uvLockRecord
	lockData, ok := readRegularFile(filepath.Join(dir, "uv.lock"), maxLockBytes)
	if !ok || tomlDepthOver(lockData, maxLockDepth) {
		return nil, false
	}
	if _, err := toml.Decode(string(lockData), &lock); err != nil {
		return nil, false
	}
	recorded := map[string]bool{}
	record := func(names []uvLockName) {
		for _, n := range names {
			recorded[canonicalPackageName(n.Name)] = true
		}
	}
	for _, g := range lock.Manifest.DependencyGroups {
		record(g)
	}
	for _, pk := range lock.Package {
		if pk.Source.Editable == "." || pk.Source.Virtual == "." {
			record(pk.Metadata.RequiresDist)
			for _, g := range pk.Metadata.RequiresDev {
				record(g)
			}
		}
	}
	declared := slices.Concat(p.Project.Dependencies, p.Tool.UV.DevDependencies)
	for _, reqs := range p.Project.OptionalDependencies {
		declared = append(declared, reqs...)
	}
	for _, entries := range p.DependencyGroups {
		for _, e := range entries {
			// An {include-group = ...} table adds no name of its own.
			if s, ok := e.(string); ok {
				declared = append(declared, s)
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range declared {
		m := pep508.FindStringSubmatch(strings.TrimSpace(r))
		if m == nil {
			continue
		}
		if n := canonicalPackageName(m[1]); !recorded[n] && !seen[n] {
			seen[n] = true
			missing = append(missing, n)
		}
	}
	slices.Sort(missing)
	return missing, slices.Contains(p.Project.Dynamic, "dependencies")
}

// uvWorkspaceMember reports whether the nearest workspace root above dir lists it as a member, as uv finds one.
func uvWorkspaceMember(dir string) bool {
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		var p uvDeclared
		if data, err := readTOML(filepath.Join(parent, "pyproject.toml")); err == nil {
			if _, err := decodeTOML(data, &p); err == nil && p.Tool.UV.Workspace != nil {
				rel, err := filepath.Rel(parent, dir)
				if err != nil {
					return false
				}
				match := func(globs []string) bool {
					return slices.ContainsFunc(globs, func(g string) bool {
						ok, _ := doublestar.Match(path.Clean(g), filepath.ToSlash(rel))
						return ok
					})
				}
				return match(p.Tool.UV.Workspace.Members) && !match(p.Tool.UV.Workspace.Exclude)
			}
		}
		if filepath.Dir(parent) == parent {
			return false
		}
	}
}

// maxNamedMissing bounds how many unlocked names one warning lists.
const maxNamedMissing = 5

// warnUnlockedDeps warns when a uv.lock, which uv export --frozen reads as written, cannot cover what its pyproject.toml lists.
func warnUnlockedDeps(ctx context.Context, root, dir string) {
	missing, dynamic := unlockedDeps(dir)
	lock := filepath.Join(dir, "uv.lock")
	if r, err := filepath.Rel(root, lock); err == nil && filepath.IsLocal(r) {
		lock = r
	}
	if dynamic {
		warn.Add(ctx, warn.Entry{
			Class: "uv:dynamic-lock",
			One:   fmt.Sprintf("uv: %s read as written: its project computes its dependencies when built, which a scan never does", lock),
			Many:  "uv: %d uv.lock files read as written: their projects compute their dependencies when built, which a scan never does",
			Item:  lock,
		})
	}
	if len(missing) == 0 {
		return
	}
	names := strings.Join(missing, ", ")
	if len(missing) > maxNamedMissing {
		names = fmt.Sprintf("%s and %d more", strings.Join(missing[:maxNamedMissing], ", "), len(missing)-maxNamedMissing)
	}
	warn.Add(ctx, warn.Entry{
		Class: "uv:stale-lock",
		One:   fmt.Sprintf("uv: %s is older than pyproject.toml, which lists %s that the lock does not record, so what they install is not fully covered (run uv lock)", lock, names),
		Many:  "uv: %d uv.lock files are older than their pyproject.toml, so what was added since is not fully covered (OSSPREY_VERBOSE=1 lists them)",
		Item:  fmt.Sprintf("%s: %s", lock, names),
	})
}
