package catalog

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/anchore/syft/syft/pkg"
)

// npmLockClassifier decides, for entries syft parsed out of committed
// package-lock.json files, which ones name a package npm would fetch from the
// registry on install. Syft's NpmPackageLockEntry metadata only carries the
// "resolved" URL, and an absent "resolved" does NOT mean the entry is
// unpublished: npm omits it for cache-installed deps and hand-edited (or
// attacker-injected) lockfile entries, yet `npm install`/`npm ci` still fetch
// name@version from the registry. So for entries without a "resolved" URL we
// re-read the lockfile itself, where the packages-map key tells root project,
// workspace/path members and link: deps apart from real registry deps.
//
// Lockfiles are parsed at most once per Catalog run (cache keyed by path).
// Not safe for concurrent use — Catalog consumes cataloger output serially.
type npmLockClassifier struct {
	read  fileReader
	cache map[string]map[string]struct{} // lockfile path -> registry name@version set
}

func newNpmLockClassifier(root string) *npmLockClassifier {
	return newNpmLockClassifierFrom(hostReader(root))
}

// newNpmLockClassifierFrom returns a classifier reading lockfiles with read.
func newNpmLockClassifierFrom(read fileReader) *npmLockClassifier {
	return &npmLockClassifier{read: read, cache: map[string]map[string]struct{}{}}
}

// isRegistryDep reports whether the syft lock package p appears in its
// package-lock.json as a registry dependency (rather than the root project or
// a local workspace/link entry).
func (c *npmLockClassifier) isRegistryDep(p pkg.Package) bool {
	key := p.Name + "@" + p.Version
	for _, l := range p.Locations.ToSlice() {
		if filepath.Base(l.RealPath) != "package-lock.json" {
			continue
		}
		if _, ok := c.registryEntries(l.RealPath)[key]; ok {
			return true
		}
	}
	return false
}

// committedNpmLock is the subset of package-lock.json needed to classify
// entries. "packages" is the lockfileVersion 2/3 shape; v1 lockfiles only
// carry "dependencies".
type committedNpmLock struct {
	Packages map[string]struct {
		Name     string `json:"name"` // set on the root ("") entry and on aliased deps
		Version  string `json:"version"`
		Resolved string `json:"resolved"`
		Link     bool   `json:"link"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

// registryEntries parses the lockfile at lockPath (once; cached, including
// failures) and returns the name@version set of its registry dependencies.
func (c *npmLockClassifier) registryEntries(lockPath string) map[string]struct{} {
	if set, ok := c.cache[lockPath]; ok {
		return set
	}
	set := map[string]struct{}{}
	c.cache[lockPath] = set

	data, err := c.read(lockPath)
	if err != nil {
		return set
	}
	var lf committedNpmLock
	if err := json.Unmarshal(data, &lf); err != nil {
		return set
	}

	if lf.Packages != nil { // lockfileVersion 2/3
		for key, e := range lf.Packages {
			// "" is the root project; a key outside node_modules is a
			// workspace/path member's own manifest — neither is on the registry.
			if key == "" || !strings.Contains(key, "node_modules/") {
				continue
			}
			if e.Link || e.Version == "" || isLocalNpmResolved(e.Resolved) {
				continue
			}
			name := e.Name // aliased dep: syft emits the real package name
			if name == "" {
				name = npmNameFromLockKey(key)
			}
			set[name+"@"+e.Version] = struct{}{}
		}
		return set
	}

	// lockfileVersion 1: every top-level "dependencies" entry is a dep (the
	// root project never appears); local/git deps carry a URL-ish version.
	for name, e := range lf.Dependencies {
		if e.Version == "" || strings.ContainsAny(e.Version, ":/") {
			continue
		}
		set[name+"@"+e.Version] = struct{}{}
	}
	return set
}

// isLocalNpmResolved reports whether a lockfile "resolved" value points at
// local code instead of a registry tarball. npm 7+ records a link entry's
// (workspace member's) target as a bare relative path, e.g. "packages/lib":
// anything without a scheme is a path, never a registry or git source.
func isLocalNpmResolved(resolved string) bool {
	if strings.HasPrefix(resolved, "file:") || strings.HasPrefix(resolved, "link:") {
		return true
	}
	return resolved != "" && !strings.Contains(resolved, ":")
}

// npmLocalProtocols are the npm/yarn/pnpm dependency protocols whose "version"
// names local code — a sibling directory or a workspace member — rather than a
// published release: "link:../x", "file:./y", "workspace:*", "portal:../z".
var npmLocalProtocols = []string{"link:", "file:", "workspace:", "portal:"}

// isLocalNpmVersion reports whether an npm component version is a local or
// workspace protocol spec rather than a published release. Such a component is
// the project's own code wired to a local path or workspace member, so it is
// never on the registry: submitting it yields a spurious NOT_FOUND (or a
// dependency-confusion hit on a public name) and a purl like
// pkg:npm/bar@link:../bar. The lockfile-metadata drops (isUnpublishedNpmLockEntry)
// miss a package-lock.json entry whose "version" holds the protocol spec with no
// "resolved" field, so this version-shape check backs them up wherever syft
// reads the spec straight into the component version.
func isLocalNpmVersion(version string) bool {
	v := strings.TrimSpace(version)
	for _, proto := range npmLocalProtocols {
		if strings.HasPrefix(v, proto) {
			return true
		}
	}
	return false
}
