package catalog

import (
	"path"
	"strings"

	"github.com/anchore/syft/syft/pkg"
)

// pythonLockLocals decides which entries syft read out of a Python lockfile
// name the project's own code: uv's editable, virtual and directory sources,
// and poetry and pdm directory dependencies. syft keeps only a source's value
// (uv's `{ editable = "." }` becomes the index "."), so the lockfile is read
// again for the kind. A local archive (uv's `path`, poetry's `file`) is kept:
// it may be someone else's package, and checking it errs toward checking.
//
// Lockfiles are parsed at most once per run (cache keyed by path). Not safe
// for concurrent use, like npmLockClassifier.
type pythonLockLocals struct {
	read  fileReader
	cache map[string]map[string]struct{} // lockfile path -> local name@version set
}

func newPythonLockLocalsFrom(read fileReader) *pythonLockLocals {
	return &pythonLockLocals{read: read, cache: map[string]map[string]struct{}{}}
}

// isLocal reports whether the lockfile p was read from records it as local code.
func (c *pythonLockLocals) isLocal(p pkg.Package) bool {
	var parse func([]byte) []string
	key := canonicalPackageName(p.Name) + "@" + p.Version
	switch m := p.Metadata.(type) {
	case pkg.PythonUvLockEntry:
		// A universal uv.lock can hold one release from a source tree on one
		// platform and from a registry on another, so the source is part of the key.
		parse = uvLockLocals
		key += "@" + m.Index
	case pkg.PythonPoetryLockEntry:
		parse = poetryLockLocals
	case pkg.PythonPdmLockEntry:
		parse = pdmLockLocals
	default:
		return false
	}
	for _, l := range p.Locations.ToSlice() {
		if _, ok := c.locals(l.RealPath, parse)[key]; ok {
			return true
		}
	}
	return false
}

func (c *pythonLockLocals) locals(lockPath string, parse func([]byte) []string) map[string]struct{} {
	if set, ok := c.cache[lockPath]; ok {
		return set
	}
	set := map[string]struct{}{}
	c.cache[lockPath] = set
	data, err := c.read(lockPath)
	if err != nil {
		return set
	}
	for _, k := range parse(data) {
		set[k] = struct{}{}
	}
	return set
}

// uvLockLocals returns name@version@source for every uv.lock package built
// from a source tree, the source being the value syft records as its index.
func uvLockLocals(data []byte) []string {
	var lock struct {
		Package []struct {
			Name    string            `toml:"name"`
			Version string            `toml:"version"`
			Source  map[string]string `toml:"source"`
		} `toml:"package"`
	}
	if _, err := decodeTOML(data, &lock); err != nil {
		return nil
	}
	var out []string
	for _, p := range lock.Package {
		for _, kind := range []string{"editable", "virtual", "directory"} {
			if v, ok := p.Source[kind]; ok {
				out = append(out, canonicalPackageName(p.Name)+"@"+p.Version+"@"+v)
				break
			}
		}
	}
	return out
}

// poetryLockLocals returns the name@version of every poetry.lock directory dependency.
func poetryLockLocals(data []byte) []string {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  struct {
				Type string `toml:"type"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if _, err := decodeTOML(data, &lock); err != nil {
		return nil
	}
	var out []string
	for _, p := range lock.Package {
		if p.Source.Type == "directory" {
			out = append(out, canonicalPackageName(p.Name)+"@"+p.Version)
		}
	}
	return out
}

// pythonArchiveExts are the file names a pdm `path` dependency has when it is
// a built distribution rather than a source tree.
var pythonArchiveExts = []string{".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"}

// pdmLockLocals returns the name@version of every pdm.lock dependency on a
// source tree: an editable one, or a path that names no archive.
func pdmLockLocals(data []byte) []string {
	var lock struct {
		Package []struct {
			Name     string `toml:"name"`
			Version  string `toml:"version"`
			Path     string `toml:"path"`
			Editable bool   `toml:"editable"`
		} `toml:"package"`
	}
	if _, err := decodeTOML(data, &lock); err != nil {
		return nil
	}
	var out []string
	for _, p := range lock.Package {
		if p.Editable || p.Path != "" && !hasArchiveExt(p.Path) {
			out = append(out, canonicalPackageName(p.Name)+"@"+p.Version)
		}
	}
	return out
}

func hasArchiveExt(p string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(p, `\`, "/")))
	for _, ext := range pythonArchiveExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}
