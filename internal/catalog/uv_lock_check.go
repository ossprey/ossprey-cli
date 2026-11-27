package catalog

import (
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
			Editable string `toml:"editable"`
			Virtual  string `toml:"virtual"`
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

// covers reports whether the lock holds key, and holds it unconditionally when the pyproject's entry has no marker.
func (s reqSet) covers(key string, marked bool) bool {
	lockMarked, ok := s[key]
	return ok && (marked || !lockMarked)
}

// checkUVLock compares dir's pyproject.toml with the requirements its uv.lock records, as uv lock --check would, without running anything; all reports every part as changed.
func checkUVLock(dir string, all bool) uvDrift {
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
		floor:       pythonConstraintFloor(p.Project.RequiresPython),
		overrides:   p.Tool.UV.OverrideDependencies,
		constraints: p.Tool.UV.ConstraintDependencies,
	}
	hasProject := p.Project.Name != "" || len(p.Project.Dependencies) > 0 || len(p.Project.Dynamic) > 0
	groups := pyprojectGroups(&p)
	d.self = selfReference(p.Project.Name, groups)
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
	lockFloor := pythonConstraintFloor(lock.RequiresPython)
	if d.floor == "" {
		d.floor = lockFloor
	} else if lockFloor != "" && floorBelow(d.floor, lockFloor) {
		// A lowered floor lets uv pick releases for Pythons the lock never resolved.
		return everything()
	}
	if all {
		return everything()
	}
	src := newUVSources(&p)
	if !sameReqs(p.Tool.UV.OverrideDependencies, lock.Manifest.Overrides, src) || !sameReqs(p.Tool.UV.ConstraintDependencies, lock.Manifest.Constraints, src) {
		return everything()
	}

	lockedGroups := lock.Manifest.DependencyGroups
	var dist map[string]reqSet
	for _, l := range lock.Package {
		if l.Source.Editable == "." || l.Source.Virtual == "." {
			dist, lockedGroups = bySection(l.Metadata.RequiresDist), l.Metadata.RequiresDev
			break
		}
	}
	if hasProject && dist == nil {
		return everything()
	}

	missing := func(reqs []string, have reqSet, section string) bool {
		for _, r := range reqs {
			k, marked, ok := pep508Key(r, src, section)
			if !ok || !have.covers(k, marked) {
				return true
			}
		}
		return false
	}
	d.project = !depsDynamic && missing(p.Project.Dependencies, dist[""], "")
	if !extrasDynamic {
		for e, reqs := range p.Project.OptionalDependencies {
			if missing(reqs, dist["extra:"+canonicalPackageName(e)], "extra:"+canonicalPackageName(e)) {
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
	for g, reqs := range groups {
		if missing(reqs, byGroup[canonicalPackageName(g)], "group:"+canonicalPackageName(g)) {
			d.groups = append(d.groups, g)
		}
	}
	slices.Sort(d.extras)
	slices.Sort(d.groups)
	return d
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

// bySection splits the root project's recorded requirements into its dependencies ("") and each extra ("extra:<name>"), as uv marks an extra's with extra == '<name>'.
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
	for _, r := range reqs {
		k, marked, ok := pep508Key(r, src, "manifest")
		if !ok || !have.covers(k, marked) {
			return false
		}
	}
	return true
}

// selfReference is the project as its dependency groups name it, with every extra they ask for, or "" when none does.
func selfReference(name string, groups map[string][]string) string {
	if name == "" {
		return ""
	}
	found := false
	var extras []string
	for _, reqs := range groups {
		for _, r := range reqs {
			r, _, _ = strings.Cut(r, ";")
			if m := pep508Head.FindStringSubmatch(r); m != nil && canonicalPackageName(m[1]) == canonicalPackageName(name) {
				found = true
				extras = append(extras, strings.Split(m[2], ",")...)
			}
		}
	}
	if !found {
		return ""
	}
	return nameKey(name, extras)
}

// pyprojectGroups is each dependency group's requirements with its include-group entries expanded, as uv records them, and tool.uv.dev-dependencies under "dev" as uv merges them.
func pyprojectGroups(p *uvProject) map[string][]string {
	byName := map[string]string{}
	for g := range p.DependencyGroups {
		byName[canonicalPackageName(g)] = g
	}
	var expand func(g string, seen map[string]bool) []string
	expand = func(g string, seen map[string]bool) []string {
		if seen[g] {
			return nil
		}
		seen[g] = true
		reqs := []string{}
		for _, e := range p.DependencyGroups[g] {
			switch v := e.(type) {
			case string:
				reqs = append(reqs, v)
			case map[string]any:
				if inc, ok := v["include-group"].(string); ok {
					reqs = append(reqs, expand(byName[canonicalPackageName(inc)], seen)...)
				}
			}
		}
		return reqs
	}
	groups := map[string][]string{}
	for g := range p.DependencyGroups {
		groups[g] = expand(g, map[string]bool{})
	}
	if len(p.Tool.UV.DevDependencies) > 0 {
		dev := "dev"
		if g, ok := byName["dev"]; ok {
			dev = g
		}
		groups[dev] = append(groups[dev], p.Tool.UV.DevDependencies...)
	}
	return groups
}

// uvSources is tool.uv.sources by canonical name, with tool.uv.index names resolved to their URLs.
type uvSources struct {
	byName  map[string]any
	indexes map[string]string
}

func newUVSources(p *uvProject) uvSources {
	s := uvSources{byName: map[string]any{}, indexes: map[string]string{}}
	for n, v := range p.Tool.UV.Sources {
		s.byName[canonicalPackageName(n)] = v
	}
	for _, ix := range p.Tool.UV.Index {
		s.indexes[ix.Name] = ix.URL
	}
	return s
}

// source is the lock key part tool.uv.sources gives name in section, "" when no source applies, or "unknown" for a shape this cannot compare.
func (s uvSources) source(name, spec, section string) string {
	v, ok := s.byName[canonicalPackageName(name)]
	if !ok || section == "manifest" {
		return ""
	}
	t, ok := v.(map[string]any)
	if !ok {
		return "unknown"
	}
	// A source scoped to a group or extra applies to that group's or extra's requirements only.
	if g, ok := t["group"].(string); ok && section != "group:"+canonicalPackageName(g) {
		return ""
	}
	if e, ok := t["extra"].(string); ok && section != "extra:"+canonicalPackageName(e) {
		return ""
	}
	str := func(k string) string { v, _ := t[k].(string); return v }
	switch {
	case str("git") != "":
		q := url.Values{}
		for _, k := range []string{"tag", "branch", "rev", "subdirectory"} {
			if v := str(k); v != "" {
				q.Set(k, v)
			}
		}
		return "git " + gitTarget(str("git"), q)
	case str("url") != "":
		return "url " + withoutFragment(str("url"))
	case str("path") != "":
		return "local " + localTarget(str("path"))
	case t["workspace"] == true:
		return "local *"
	case str("index") != "":
		u, ok := s.indexes[str("index")]
		if !ok {
			return "unknown"
		}
		return "index " + strings.TrimRight(u, "/") + " " + specKey(spec)
	}
	return "unknown"
}

// lockReqKeys are a recorded requirement's keys: its own, and for a local one also "local *", which a workspace source matches.
func lockReqKeys(r uvLockReq) []string {
	k := lockReqKey(r)
	if r.Path != "" || r.Directory != "" || r.Editable != "" || r.Virtual != "" {
		return []string{k, nameKey(r.Name, r.Extras) + " local *"}
	}
	return []string{k}
}

// addReq records every key of r.
func (s reqSet) addReq(r uvLockReq, marked bool) {
	for _, k := range lockReqKeys(r) {
		s.add(k, marked)
	}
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

// pep508Key is a pyproject requirement's key in section, and whether it carries an environment marker; ok is false for a shape this cannot compare.
func pep508Key(req string, src uvSources, section string) (key string, marked, ok bool) {
	req, marker, _ := strings.Cut(req, ";")
	m := pep508Head.FindStringSubmatch(req)
	if m == nil {
		return "", false, false
	}
	name, spec := m[1], strings.TrimSpace(m[3])
	extras := strings.Split(m[2], ",")
	source := ""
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
			source = "git " + gitTarget(base, q)
		case strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://"):
			source = "url " + withoutFragment(ref)
		default:
			return "", false, false
		}
	} else if s := src.source(name, spec, section); s == "unknown" {
		return "", false, false
	} else if s != "" {
		source = s
	} else {
		source = "spec " + specKey(spec)
	}
	return nameKey(name, extras) + " " + source, strings.TrimSpace(marker) != "", true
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
	if d.self != "" {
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
