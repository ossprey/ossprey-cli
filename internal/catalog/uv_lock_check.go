package catalog

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/anchore/syft/syft/pkg"
	"github.com/bmatcuk/doublestar/v4"
)

// uvProject is what a pyproject.toml declares that uv locks.
type uvProject struct {
	Project struct {
		Name                 string              `toml:"name"`
		RequiresPython       string              `toml:"requires-python"`
		Dynamic              []string            `toml:"dynamic"`
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		UV struct {
			DevDependencies        []string       `toml:"dev-dependencies"`
			OverrideDependencies   []string       `toml:"override-dependencies"`
			ConstraintDependencies []string       `toml:"constraint-dependencies"`
			Sources                map[string]any `toml:"sources"`
			Index                  []struct {
				Name string `toml:"name"`
				URL  string `toml:"url"`
			} `toml:"index"`
			DependencyGroups map[string]struct {
				RequiresPython string `toml:"requires-python"`
			} `toml:"dependency-groups"`
			Workspace *struct {
				Members []string `toml:"members"`
				Exclude []string `toml:"exclude"`
			} `toml:"workspace"`
		} `toml:"uv"`
	} `toml:"tool"`
}

// uvLockReq is one requirement uv recorded the lock as made from.
type uvLockReq struct {
	Name      string   `toml:"name"`
	Extras    []string `toml:"extras"`
	Specifier string   `toml:"specifier"`
	Marker    string   `toml:"marker"`
	URL       string   `toml:"url"`
	Git       string   `toml:"git"`
	Path      string   `toml:"path"`
	Directory string   `toml:"directory"`
	Editable  string   `toml:"editable"`
	Virtual   string   `toml:"virtual"`
	Index     string   `toml:"index"`
}

type uvLock struct {
	RequiresPython string `toml:"requires-python"`
	Manifest       struct {
		DependencyGroups map[string][]uvLockReq `toml:"dependency-groups"`
		Overrides        []uvLockReq            `toml:"overrides"`
		Constraints      []uvLockReq            `toml:"constraints"`
	} `toml:"manifest"`
	Package []struct {
		Source struct {
			Editable  string `toml:"editable"`
			Virtual   string `toml:"virtual"`
			Directory string `toml:"directory"`
			Path      string `toml:"path"`
		} `toml:"source"`
		Metadata struct {
			RequiresDist []uvLockReq            `toml:"requires-dist"`
			RequiresDev  map[string][]uvLockReq `toml:"requires-dev"`
		} `toml:"metadata"`
	} `toml:"package"`
}

// uvDrift is what a pyproject.toml declares that its uv.lock was not made from, read without running anything.
type uvDrift struct {
	project     bool     // [project].dependencies
	extras      []string // optional-dependency extras, as the pyproject names them
	groups      []string // dependency groups, as the pyproject names them
	dynamic     bool     // the build backend computes dependencies, so only running it could tell
	floor       string   // the lowest Python the project supports, for the refresh
	overrides   []string // tool.uv override-dependencies, for the refresh
	constraints []string // tool.uv constraint-dependencies, for the refresh
	self        string   // the project, with the extras its dependency groups ask for, when a group names it
	selfGroups  []string // the dependency groups that name the project itself
	static      bool     // the project declares no dynamic metadata, so uv reads it without building
	unbounded   bool     // requires-python sets no lower bound, so floor is the oldest Python uv may target
	buildable   string   // what the pyproject names that a refresh could build, so none runs
	localDrift  []string // local dependencies outside the scan whose pyproject.toml the lock was not made from
}

func (d uvDrift) stale() bool { return d.project || len(d.extras) > 0 || len(d.groups) > 0 }

// reqSet maps a requirement key to whether every lock entry under it carries an environment marker.
type reqSet map[string]bool

func (s reqSet) add(key string, marked bool) {
	if prev, ok := s[key]; ok {
		marked = prev && marked
	}
	s[key] = marked
}

// addReq records every key of r.
func (s reqSet) addReq(r uvLockReq, marked bool) {
	for _, k := range lockReqKeys(r) {
		s.add(k, marked)
	}
}

// covers reports whether the lock holds key, and holds it unconditionally when the pyproject's entry has no marker.
func (s reqSet) covers(key string, marked bool) bool {
	lockMarked, ok := s[key]
	return ok && (marked || !lockMarked)
}

// missingReqs reports whether reqs, read in section, hold a requirement have lacks; presence compares names and sources only, for requirements uv adds markers to.
func missingReqs(reqs []string, have reqSet, src uvSources, section string, presence bool) bool {
	for _, r := range reqs {
		keys, marked, anyOf, ok := pep508Key(r, src, section)
		if !ok {
			return true
		}
		if anyOf {
			if !slices.ContainsFunc(keys, func(k string) bool { return have.covers(k, true) }) {
				return true
			}
			continue
		}
		for _, k := range keys {
			if !have.covers(k, marked || presence) {
				return true
			}
		}
	}
	return false
}

// checkUVLock compares dir's pyproject.toml with the requirements its uv.lock records, as uv lock --check would, without running anything; all reports every part as changed, and root bounds the local dependencies the scan reads itself.
func checkUVLock(dir, root string, all bool) uvDrift {
	var p uvProject
	data, err := readTOML(filepath.Join(dir, "pyproject.toml"))
	if err != nil {
		return uvDrift{}
	}
	if _, err := decodeTOML(data, &p); err != nil {
		return uvDrift{}
	}
	depsDynamic := slices.Contains(p.Project.Dynamic, "dependencies")
	extrasDynamic := slices.Contains(p.Project.Dynamic, "optional-dependencies")
	d := uvDrift{
		dynamic:     depsDynamic || extrasDynamic,
		floor:       requiresPythonFloor(p.Project.RequiresPython),
		overrides:   p.Tool.UV.OverrideDependencies,
		constraints: p.Tool.UV.ConstraintDependencies,
		buildable:   buildable(&p),
	}
	declared := strings.TrimSpace(p.Project.RequiresPython) != ""
	if d.floor == "" {
		// A range with no lower bound admits every Python uv can target, and with none at all uv takes whichever Python runs it, so the refresh starts at the lowest.
		d.floor, d.unbounded = lowestUVPythons[0], true
	}
	hasProject := p.Project.Name != "" || len(p.Project.Dependencies) > 0 || len(p.Project.Dynamic) > 0
	groups := pyprojectGroups(&p)
	d.self, d.selfGroups = selfReference(p.Project.Name, groups)
	d.static = len(p.Project.Dynamic) == 0
	everything := func() uvDrift {
		d.project = hasProject && !depsDynamic
		if !extrasDynamic {
			d.extras = slices.Sorted(maps.Keys(p.Project.OptionalDependencies))
		}
		d.groups = slices.Sorted(maps.Keys(groups))
		return d
	}

	var lock uvLock
	lockData, ok := readRegularFile(filepath.Join(dir, "uv.lock"), maxLockBytes)
	if !ok || tomlDepthOver(lockData, maxLockDepth) {
		return everything()
	}
	if _, err := toml.Decode(string(lockData), &lock); err != nil {
		return everything()
	}
	// A lowered floor lets uv pick releases for Pythons the lock never resolved; with no requires-python the lock's floor is only the Python that wrote it.
	if lockFloor := requiresPythonFloor(lock.RequiresPython); declared && lockFloor != "" && floorBelow(d.floor, lockFloor) {
		return everything()
	}
	if all {
		return everything()
	}
	d.localDrift = staleLocalDeps(dir, root, &lock)
	src := newUVSources(&p, dir, dir)
	// A dropped override lets back what it replaced; a dropped constraint only widens what the lock already satisfies.
	if !sameReqs(p.Tool.UV.OverrideDependencies, lock.Manifest.Overrides, src) || droppedReq(p.Tool.UV.OverrideDependencies, lock.Manifest.Overrides, src) ||
		!sameReqs(p.Tool.UV.ConstraintDependencies, lock.Manifest.Constraints, src) {
		return everything()
	}

	lockedGroups := lock.Manifest.DependencyGroups
	var dist map[string]reqSet
	roots := 0
	for _, l := range lock.Package {
		if l.Source.Editable == "." || l.Source.Virtual == "." || l.Source.Directory == "." {
			roots++
			dist, lockedGroups = bySection(l.Metadata.RequiresDist), l.Metadata.RequiresDev
		}
	}
	// Two packages at "." leave which one uv reads to uv, so neither can stand for the project.
	if roots > 1 || hasProject && dist == nil {
		return everything()
	}

	d.project = !depsDynamic && missingReqs(p.Project.Dependencies, dist[""], src, "", false)
	if !extrasDynamic {
		for e, reqs := range p.Project.OptionalDependencies {
			section := "extra:" + canonicalPackageName(e)
			if missingReqs(reqs, dist[section], src, section, false) {
				d.extras = append(d.extras, e)
			}
		}
	}
	byGroup := map[string]reqSet{}
	for g, reqs := range lockedGroups {
		s := reqSet{}
		for _, r := range reqs {
			s.addReq(r, r.Marker != "")
		}
		byGroup[canonicalPackageName(g)] = s
	}
	groupPython := map[string]bool{}
	for g, t := range p.Tool.UV.DependencyGroups {
		groupPython[canonicalPackageName(g)] = t.RequiresPython != ""
	}
	for g, reqs := range groups {
		if reqs == nil {
			// An include cycle uv refuses to read; resolving it lets uv say so.
			d.groups = append(d.groups, g)
			continue
		}
		section := "group:" + canonicalPackageName(g)
		// A group's own requires-python reaches the lock as a marker uv writes on each of its requirements.
		if missingReqs(reqs, byGroup[canonicalPackageName(g)], src, section, groupPython[canonicalPackageName(g)]) {
			d.groups = append(d.groups, g)
		}
	}
	slices.Sort(d.extras)
	slices.Sort(d.groups)
	return d
}

// buildable names what p declares that uv pip compile could build despite --no-build, an editable or workspace directory and whatever sources it reaches, or "" when nothing.
func buildable(p *uvProject) string {
	for _, n := range slices.Sorted(maps.Keys(p.Tool.UV.Sources)) {
		entries, ok := sourceEntries(p.Tool.UV.Sources[n])
		if !ok {
			return fmt.Sprintf("a source it cannot read (%s)", n)
		}
		for _, t := range entries {
			// An archive cannot be built under --no-build, editable or not; a directory can.
			if p, ok := t["path"].(string); ok && !isArchive(p) {
				return fmt.Sprintf("a path source (%s)", n)
			}
			for _, k := range []string{"workspace", "git"} {
				if _, has := t[k]; has {
					return fmt.Sprintf("a %s source (%s)", k, n)
				}
			}
		}
	}
	reqs := slices.Concat(p.Project.Dependencies, p.Tool.UV.DevDependencies, p.Tool.UV.OverrideDependencies, p.Tool.UV.ConstraintDependencies)
	for _, e := range p.Project.OptionalDependencies {
		reqs = append(reqs, e...)
	}
	for _, g := range pyprojectGroups(p) {
		reqs = append(reqs, g...)
	}
	for _, r := range reqs {
		req, _ := cutMarker(r)
		m := pep508Head.FindStringSubmatch(req)
		if m == nil {
			continue
		}
		if ref, isRef := strings.CutPrefix(strings.TrimSpace(m[3]), "@"); isRef {
			if l := strings.ToLower(strings.TrimSpace(ref)); !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "http://") && !(strings.HasPrefix(l, "file:") && isArchive(withoutFragment(l))) {
				return fmt.Sprintf("a direct reference (%s)", m[1])
			}
		}
	}
	return ""
}

// uvWorkspaceMember reports whether the nearest workspace root above dir lists it as a member, as uv finds one.
func uvWorkspaceMember(dir string) bool {
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		var p uvProject
		if data, err := readTOML(filepath.Join(parent, "pyproject.toml")); err == nil {
			if _, err := decodeTOML(data, &p); err == nil && p.Tool.UV.Workspace != nil {
				rel, err := filepath.Rel(parent, dir)
				if err != nil {
					return false
				}
				rel = filepath.ToSlash(rel)
				match := func(globs []string) bool {
					for _, g := range globs {
						if ok, _ := doublestar.Match(path.Clean(g), rel); ok {
							return true
						}
					}
					return false
				}
				return match(p.Tool.UV.Workspace.Members) && !match(p.Tool.UV.Workspace.Exclude)
			}
		}
		if filepath.Dir(parent) == parent {
			return false
		}
	}
}

// staleLocalDeps lists the local dependencies outside root whose pyproject.toml declares what the lock in dir was not made from, since nothing else in the scan reads them.
func staleLocalDeps(dir, root string, lock *uvLock) []string {
	var out []string
	for _, l := range lock.Package {
		src := l.Source.Editable + l.Source.Virtual + l.Source.Directory + l.Source.Path
		if src == "" || src == "." || isArchive(src) {
			continue
		}
		bdir := filepath.Join(dir, filepath.FromSlash(src))
		if filepath.IsAbs(src) {
			bdir = src
		}
		if insideDir(root, bdir) {
			continue
		}
		if localDepDrifted(dir, bdir, l.Metadata.RequiresDist) {
			out = append(out, bdir)
		}
	}
	return out
}

// localDepDrifted reports whether the project in bdir declares a dependency or extra its recorded requires-dist lacks, or cannot be read without building it.
func localDepDrifted(lockDir, bdir string, dist []uvLockReq) bool {
	var b uvProject
	data, err := readTOML(filepath.Join(bdir, "pyproject.toml"))
	if err != nil {
		return true
	}
	if _, err := decodeTOML(data, &b); err != nil || slices.Contains(b.Project.Dynamic, "dependencies") || slices.Contains(b.Project.Dynamic, "optional-dependencies") {
		return true
	}
	src := newUVSources(&b, bdir, lockDir)
	sections := bySection(dist)
	if missingReqs(b.Project.Dependencies, sections[""], src, "", false) {
		return true
	}
	for e, reqs := range b.Project.OptionalDependencies {
		section := "extra:" + canonicalPackageName(e)
		if missingReqs(reqs, sections[section], src, section, false) {
			return true
		}
	}
	return false
}

func isArchive(p string) bool {
	p = strings.ToLower(p)
	for _, s := range []string{".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar.xz"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

// insideDir reports whether p is dir or below it.
func insideDir(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && filepath.IsLocal(rel)
}

// lowestUVPythons are the oldest Pythons uv pip compile --python-version may accept, oldest first: uv 0.10.12 added 3.6, which 0.10.4 refuses.
var lowestUVPythons = []string{"3.6", "3.7"}

// uvRefusedPython is uv's whole refusal line, so a path or other text that merely contains its words never matches.
var uvRefusedPython = regexp.MustCompile(`^\s*(?:error: )?Invalid version request: Python <[0-9.]+ is not supported but ([0-9.]+) was requested\.?\s*$`)

// refusedPython reports whether uv's own output says it cannot target floor, which no other failure, or a path in the error, can mimic.
func refusedPython(err error, floor string) bool {
	var te *toolError
	if !errors.As(err, &te) {
		return false
	}
	for _, l := range te.detail {
		if m := uvRefusedPython.FindStringSubmatch(l); m != nil && m[1] == floor {
			return true
		}
	}
	return false
}

var exclusiveLower = regexp.MustCompile(`>\s*(\d)`)

// requiresPythonFloor is the lowest Python minor a requires-python admits, an exclusive bound counting its own minor, since >3.7 admits 3.7.1.
func requiresPythonFloor(spec string) string {
	return pythonConstraintFloor(exclusiveLower.ReplaceAllString(spec, ">=$1"))
}

// floorBelow reports whether Python version a ("3.9") is lower than b.
func floorBelow(a, b string) bool {
	var am, an, bm, bn int
	if _, err := fmt.Sscanf(a, "%d.%d", &am, &an); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(b, "%d.%d", &bm, &bn); err != nil {
		return false
	}
	return am < bm || (am == bm && an < bn)
}

var extraClause = regexp.MustCompile(`(?:^|\s+and\s+)extra\s*==\s*['"]([^'"]+)['"]`)

// bySection splits a project's recorded requirements into its dependencies ("") and each extra ("extra:<name>"), as uv marks an extra's with extra == '<name>'.
func bySection(reqs []uvLockReq) map[string]reqSet {
	out := map[string]reqSet{"": {}}
	for _, r := range reqs {
		section, env := "", strings.TrimSpace(r.Marker)
		if m := extraClause.FindStringSubmatchIndex(env); m != nil {
			section = "extra:" + canonicalPackageName(env[m[2]:m[3]])
			env = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(env[:m[0]]+env[m[1]:]), "and "))
		}
		if out[section] == nil {
			out[section] = reqSet{}
		}
		out[section].addReq(r, env != "")
	}
	return out
}

// sameReqs reports whether a pyproject's override or constraint list holds nothing its lock's [manifest] list lacks.
func sameReqs(reqs []string, locked []uvLockReq, src uvSources) bool {
	have := reqSet{}
	for _, r := range locked {
		have.addReq(r, r.Marker != "")
	}
	return !missingReqs(reqs, have, src, "manifest", false)
}

// droppedReq reports whether the lock's [manifest] list records a requirement the pyproject's list no longer declares; markers are not compared, as uv drops an always-true one.
func droppedReq(reqs []string, locked []uvLockReq, src uvSources) bool {
	declared := map[string]bool{}
	for _, r := range reqs {
		keys, _, _, _ := pep508Key(r, src, "manifest")
		for _, k := range keys {
			declared[k] = true
		}
	}
	for _, l := range locked {
		if !slices.ContainsFunc(lockReqKeys(l), func(k string) bool { return declared[k] }) {
			return true
		}
	}
	return false
}

// selfReference is the project as its dependency groups name it, with every extra they ask for, and the groups that do; "" when none does.
func selfReference(name string, groups map[string][]string) (string, []string) {
	if name == "" {
		return "", nil
	}
	var extras, in []string
	for g, reqs := range groups {
		for _, r := range reqs {
			r, _ = cutMarker(r)
			if m := pep508Head.FindStringSubmatch(r); m != nil && canonicalPackageName(m[1]) == canonicalPackageName(name) {
				in = append(in, g)
				extras = append(extras, strings.Split(m[2], ",")...)
			}
		}
	}
	if len(in) == 0 {
		return "", nil
	}
	slices.Sort(in)
	return nameKey(name, extras), slices.Compact(in)
}

// maxGroupEntries bounds the requirements all expanded groups may hold together, since a chain of groups each including the next grows with the square of its length.
const maxGroupEntries = 20000

// pyprojectGroups is each dependency group's requirements with its include-group entries expanded, as uv records them, and tool.uv.dev-dependencies under "dev" as uv merges them; a group in an include cycle, which uv refuses, maps to nil, and so does every group once the expansion outgrows maxGroupEntries.
func pyprojectGroups(p *uvProject) map[string][]string {
	byName := map[string]string{}
	for g := range p.DependencyGroups {
		byName[canonicalPackageName(g)] = g
	}
	// Each group is expanded once and reused, so groups including one another cost their size, not its cube.
	done := map[string][]string{}
	cyclic := map[string]bool{}
	visiting := map[string]bool{}
	total := 0
	var expand func(g string) []string
	expand = func(g string) []string {
		if total > maxGroupEntries {
			return nil
		}
		if r, ok := done[g]; ok {
			return r
		}
		if visiting[g] {
			cyclic[g] = true
			return nil
		}
		visiting[g] = true
		seen := map[string]bool{}
		reqs := []string{}
		add := func(r string) {
			if !seen[r] {
				seen[r] = true
				reqs = append(reqs, r)
				total++
			}
		}
		for _, e := range p.DependencyGroups[g] {
			if total > maxGroupEntries {
				break
			}
			switch v := e.(type) {
			case string:
				add(v)
			case map[string]any:
				if inc, ok := v["include-group"].(string); ok {
					target := byName[canonicalPackageName(inc)]
					for _, r := range expand(target) {
						if total > maxGroupEntries {
							break
						}
						add(r)
					}
					if cyclic[target] {
						cyclic[g] = true
					}
				}
			}
		}
		visiting[g] = false
		done[g] = reqs
		return reqs
	}
	groups := map[string][]string{}
	for g := range p.DependencyGroups {
		groups[g] = expand(g)
	}
	if total > maxGroupEntries {
		for g := range groups {
			groups[g] = nil
		}
		return groups
	}
	for g := range cyclic {
		if _, ok := groups[g]; ok {
			groups[g] = nil
		}
	}
	if len(p.Tool.UV.DevDependencies) > 0 {
		dev := "dev"
		if g, ok := byName["dev"]; ok {
			dev = g
		}
		if groups[dev] != nil || !cyclic[dev] {
			groups[dev] = append(groups[dev], p.Tool.UV.DevDependencies...)
		}
	}
	return groups
}

// uvSources is tool.uv.sources by canonical name, with tool.uv.index names resolved to their URLs and path sources made relative to the lock's directory.
type uvSources struct {
	byName  map[string]any
	indexes map[string]string
	dir     string // where the pyproject naming the sources lives
	lockDir string // where the lock recording them lives
}

func newUVSources(p *uvProject, dir, lockDir string) uvSources {
	s := uvSources{byName: map[string]any{}, indexes: map[string]string{}, dir: dir, lockDir: lockDir}
	for n, v := range p.Tool.UV.Sources {
		s.byName[canonicalPackageName(n)] = v
	}
	for _, ix := range p.Tool.UV.Index {
		s.indexes[ix.Name] = ix.URL
	}
	return s
}

// sourceEntries is a tool.uv.sources value as its tables, whether one table or a list of them.
func sourceEntries(v any) ([]map[string]any, bool) {
	switch v := v.(type) {
	case map[string]any:
		return []map[string]any{v}, true
	case []map[string]any:
		return v, true
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, e := range v {
			t, ok := e.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, t)
		}
		return out, true
	}
	return nil, false
}

// source is the key part each tool.uv.sources entry that applies to name in section gives it, none when no source applies; conditional reports an entry with a marker, which uv records under that marker beside a complement it adds.
func (s uvSources) source(name, spec, section string) (keys []string, conditional, ok bool) {
	v, has := s.byName[canonicalPackageName(name)]
	if !has {
		return nil, false, true
	}
	entries, ok := sourceEntries(v)
	if !ok {
		return nil, false, false
	}
	for _, t := range entries {
		// A source scoped to a group or extra applies to that group's or extra's requirements only.
		if g, ok := t["group"].(string); ok && section != "group:"+canonicalPackageName(g) {
			continue
		}
		if e, ok := t["extra"].(string); ok && section != "extra:"+canonicalPackageName(e) {
			continue
		}
		k, ok := s.entryKey(t, spec)
		if !ok {
			return nil, false, false
		}
		keys = append(keys, k)
		if _, m := t["marker"]; m {
			conditional = true
		}
	}
	return keys, conditional, true
}

func (s uvSources) entryKey(t map[string]any, spec string) (string, bool) {
	str := func(k string) string { v, _ := t[k].(string); return v }
	switch {
	case str("git") != "":
		q := url.Values{}
		for _, k := range []string{"tag", "branch", "rev", "subdirectory"} {
			if v := str(k); v != "" {
				q.Set(k, v)
			}
		}
		return "git " + gitTarget(str("git"), q), true
	case str("url") != "":
		return "url " + withoutFragment(str("url")), true
	case str("path") != "":
		p := filepath.FromSlash(str("path"))
		if !filepath.IsAbs(p) {
			p = filepath.Join(s.dir, p)
		}
		if rel, err := filepath.Rel(s.lockDir, p); err == nil {
			p = rel
		}
		return "local " + localTarget(p), true
	case t["workspace"] == true:
		return "local *", true
	case str("index") != "":
		u, ok := s.indexes[str("index")]
		if !ok {
			return "", false
		}
		return "index " + strings.TrimRight(u, "/") + " " + specKey(spec), true
	}
	return "", false
}

// lockReqKeys are a recorded requirement's keys: its own, and for a local one also "local *", which a workspace source matches.
func lockReqKeys(r uvLockReq) []string {
	k := lockReqKey(r)
	if r.Path != "" || r.Directory != "" || r.Editable != "" || r.Virtual != "" {
		return []string{k, nameKey(r.Name, r.Extras) + " local *"}
	}
	return []string{k}
}

func lockReqKey(r uvLockReq) string {
	var source string
	switch {
	case r.URL != "":
		source = "url " + withoutFragment(r.URL)
	case r.Git != "":
		base, query, _ := strings.Cut(withoutFragment(r.Git), "?")
		q, _ := url.ParseQuery(query)
		source = "git " + gitTarget(base, q)
	case r.Path != "" || r.Directory != "" || r.Editable != "" || r.Virtual != "":
		source = "local " + localTarget(r.Path+r.Directory+r.Editable+r.Virtual)
	case r.Index != "":
		source = "index " + strings.TrimRight(r.Index, "/") + " " + specKey(r.Specifier)
	default:
		source = "spec " + specKey(r.Specifier)
	}
	return nameKey(r.Name, r.Extras) + " " + source
}

var pep508Head = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$`)

// cutMarker splits off a requirement's marker; a URL runs, as uv reads it, to whitespace or to a ';' that whitespace follows.
func cutMarker(req string) (string, string) {
	semi, at := strings.Index(req, ";"), strings.Index(req, "@")
	if semi < 0 || at < 0 || semi < at {
		r, m, _ := strings.Cut(req, ";")
		return r, m
	}
	i := at + 1
	for i < len(req) && unicode.IsSpace(rune(req[i])) {
		i++
	}
	for ; i < len(req) && !unicode.IsSpace(rune(req[i])); i++ {
		if req[i] == ';' && i+1 < len(req) && unicode.IsSpace(rune(req[i+1])) {
			return req[:i], req[i+1:]
		}
	}
	return req[:i], strings.TrimPrefix(strings.TrimSpace(req[i:]), ";")
}

// pep508Key is a pyproject requirement's keys in section, one per source entry that applies, whether it carries an environment marker, and whether any one key covers it; ok is false for a shape this cannot compare.
func pep508Key(req string, src uvSources, section string) (keys []string, marked, anyOf, ok bool) {
	req, marker := cutMarker(req)
	marked = strings.TrimSpace(marker) != ""
	m := pep508Head.FindStringSubmatch(req)
	if m == nil {
		return nil, false, false, false
	}
	name, spec := m[1], strings.TrimSpace(m[3])
	head := nameKey(name, strings.Split(m[2], ","))
	if ref, isRef := strings.CutPrefix(spec, "@"); isRef {
		ref = strings.TrimSpace(ref)
		lower := strings.ToLower(ref)
		switch {
		case strings.HasPrefix(lower, "git+"):
			// PEP 508 names a revision after the last @ of the path; uv records it as rev=.
			base, rev := strings.TrimPrefix(withoutFragment(ref), ref[:4]), ""
			if i := strings.LastIndex(base, "@"); i > strings.Index(base, "://")+2 && !strings.Contains(base[i:], "/") {
				base, rev = base[:i], base[i+1:]
			}
			q := url.Values{}
			if rev != "" {
				q.Set("rev", rev)
			}
			if _, frag, ok := strings.Cut(ref, "#"); ok {
				if f, err := url.ParseQuery(frag); err == nil && f.Get("subdirectory") != "" {
					q.Set("subdirectory", f.Get("subdirectory"))
				}
			}
			return []string{head + " git " + gitTarget(base, q)}, marked, false, true
		case strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://"):
			return []string{head + " url " + withoutFragment(ref)}, marked, false, true
		}
		return nil, false, false, false
	}
	sources, conditional, ok := src.source(name, spec, section)
	if !ok {
		return nil, false, false, false
	}
	plain := head + " spec " + specKey(spec)
	if len(sources) == 0 {
		return []string{plain}, marked, false, true
	}
	for _, s := range sources {
		keys = append(keys, head+" "+s)
	}
	if conditional {
		// A marked requirement may meet some entries' markers or none, and uv records what meets none against the default index.
		if marked {
			return append(keys, plain), true, true, true
		}
		// One marked source on an unmarked requirement leaves the rest to the default index, which uv records as a complement.
		if len(sources) == 1 {
			keys = append(keys, plain)
		}
	}
	// uv writes each conditional entry's marker itself, so only presence can be compared.
	return keys, marked || conditional, false, true
}

// nameKey is a name with its extras canonicalised, sorted and deduplicated, as uv compares them.
func nameKey(name string, extras []string) string {
	var es []string
	for _, e := range extras {
		if e = canonicalPackageName(e); e != "" {
			es = append(es, e)
		}
	}
	slices.Sort(es)
	es = slices.Compact(es)
	if len(es) == 0 {
		return canonicalPackageName(name)
	}
	return canonicalPackageName(name) + "[" + strings.Join(es, ",") + "]"
}

var specClause = regexp.MustCompile(`^(~=|===|==|!=|<=|>=|<|>)(.+)$`)

// specKey canonicalises a version specifier as uv writes it: clauses sorted, whitespace and parentheses dropped, each version in PEP 440 normal form.
func specKey(spec string) string {
	spec = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '(' || r == ')' {
			return -1
		}
		return r
	}, spec)
	if spec == "" {
		return ""
	}
	clauses := strings.Split(strings.ToLower(spec), ",")
	for i, c := range clauses {
		m := specClause.FindStringSubmatch(c)
		// ~= normalises like the rest, as uv compares it: ~=1.4 and ~=1.4.0 read as one requirement and uv sync installs the locked release (verified).
		if m == nil || m[1] == "===" || strings.HasSuffix(m[2], ".*") {
			continue
		}
		if k, local, ok := pep440Key(m[2]); ok {
			if local != "" {
				k += "+" + local
			}
			clauses[i] = m[1] + k
		}
	}
	slices.Sort(clauses)
	return strings.Join(clauses, ",")
}

func withoutFragment(u string) string {
	u, _, _ = strings.Cut(u, "#")
	return u
}

// gitTarget is a git repository URL with the revision parameters uv records, in a fixed order.
func gitTarget(base string, q url.Values) string {
	base = strings.TrimSuffix(strings.TrimPrefix(base, "git+"), "/")
	return base + "?" + q.Encode()
}

func localTarget(p string) string {
	return path.Clean(filepath.ToSlash(p))
}

// uvRefreshArgs resolves, never building, one part of dir's pyproject.toml for every Python from floor up: its dependencies (kind ""), an extra or a group.
func uvRefreshArgs(dir, floor, kind, name string, extra []string) []string {
	pyproject := filepath.Join(dir, "pyproject.toml")
	// Without a floor uv resolves from the host's Python up, dropping a requirement marked for older ones; it targets the floor without fetching it.
	args := []string{"pip", "compile", "--universal", "--no-progress", "--no-build", "--no-python-downloads"}
	if floor != "" {
		args = append(args, "--python-version", floor)
	}
	args = append(args, extra...)
	switch kind {
	case "extra":
		return append(args, "--extra", name, pyproject)
	case "group":
		return append(args, "--group", pyproject+":"+name)
	}
	return append(args, pyproject)
}

// pinFiles writes the refresh's overrides and constraints, which uv pip compile does not read from a pyproject, plus an override sending a group's reference to the project itself to dir, keeping only plain requirements.
func pinFiles(cache, dir string, d uvDrift) (args []string, skipped int) {
	overrides := d.overrides
	// Only a project uv reads statically is named by path: one with dynamic metadata would have to be built.
	if d.self != "" && d.static {
		p := filepath.ToSlash(dir)
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		overrides = append(slices.Clone(overrides), d.self+" @ "+(&url.URL{Scheme: "file", Path: p}).String())
	}
	for _, set := range []struct {
		flag string
		reqs []string
	}{{"--overrides", overrides}, {"--constraints", d.constraints}} {
		var lines []string
		for _, r := range set.reqs {
			if plainRequirement(r) {
				lines = append(lines, strings.TrimSpace(r))
			} else {
				skipped++
			}
		}
		if len(lines) == 0 {
			continue
		}
		f, err := os.CreateTemp(cache, "pins-*.txt")
		if err != nil {
			skipped += len(lines)
			continue
		}
		_, werr := f.WriteString(strings.Join(lines, "\n") + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			skipped += len(lines)
			continue
		}
		args = append(args, set.flag, f.Name())
	}
	return args, skipped
}

// plainRequirement reports a requirement safe as one requirements-file line: no option, no line break or continuation, and no ${VAR} for uv to expand.
func plainRequirement(r string) bool {
	if strings.ContainsAny(r, "$\\") || strings.IndexFunc(r, unicode.IsControl) >= 0 {
		return false
	}
	r = strings.TrimSpace(r)
	return r != "" && !strings.HasPrefix(r, "-") && pep508Head.MatchString(r)
}

// mergePackages appends to a the packages of b it lacks.
func mergePackages(a, b []pkg.Package) []pkg.Package {
	seen := make(map[string]bool, len(a))
	for _, p := range a {
		seen[p.Name+"@"+p.Version] = true
	}
	for _, p := range b {
		if !seen[p.Name+"@"+p.Version] {
			seen[p.Name+"@"+p.Version] = true
			a = append(a, p)
		}
	}
	return a
}
