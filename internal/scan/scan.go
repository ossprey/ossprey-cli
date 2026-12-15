package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"

	"github.com/ossprey/ossprey-cli/internal/alert"
	"github.com/ossprey/ossprey-cli/internal/apitext"
	"github.com/ossprey/ossprey-cli/internal/catalog"
	"github.com/ossprey/ossprey-cli/internal/env"
	"github.com/ossprey/ossprey-cli/internal/identity"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/severity"
	"github.com/ossprey/ossprey-cli/internal/trust"
	"github.com/ossprey/ossprey-cli/internal/warn"
)

type Options struct {
	Path    string
	Verbose bool
	// SkipVersionLookup disables the registry lookup that resolves unpinned
	// components to their latest published version, leaving them versionless.
	SkipVersionLookup bool
	// NoExec restricts the catalogue to manifest/lockfile parsing: the custom
	// catalogers that shell out to uv or npm are not instantiated. A lockfile
	// already enumerates the full transitive tree, so a project that has one
	// loses nothing; only a manifest-without-lockfile project degrades to its
	// direct dependencies. See catalog.Options.NoExec.
	NoExec bool
	// Timeout caps the whole catalogue; zero means no deadline. On expiry the
	// SBOM cataloged so far is returned rather than discarded.
	Timeout time.Duration
	// MaxDepth limits how many directory levels below Path are read: 1 reads
	// only Path's own files. Zero reads the whole tree. See
	// catalog.Options.MaxDepth.
	MaxDepth int
	// Trust names the sources whose packages are left out of the SBOM: not
	// checked, and not sent. See internal/trust.
	Trust trust.Policy
	// Image, when set, catalogues this container image instead of Path. See
	// catalog.CatalogImage.
	Image string
	// ImageSource and ImagePlatform pick where Image is read from and which
	// platform of a multi-arch image; empty detects the one and takes the
	// host's other.
	ImageSource   string
	ImagePlatform string
	// Progress, when set, receives one line naming the image that was read.
	Progress io.Writer
}

// ImageSources lists the values Options.ImageSource accepts besides "" (detect).
var ImageSources = catalog.ImageSources

// ErrNoComponents is returned by InjectTestVulnerability when nothing was catalogued.
var ErrNoComponents = errors.New("no components found to inject test vulnerability")

// Run catalogues `path` and returns a populated SBOM (no vulnerabilities).
// Callers decide what to do next: dump JSON, submit to API, etc.
func Run(ctx context.Context, opts Options) (*ossbom.SBOM, error) {
	if opts.Image != "" {
		return runImage(ctx, opts)
	}
	if _, err := os.Stat(opts.Path); err != nil {
		return nil, fmt.Errorf("scan path: %w", err)
	}

	// A deadline beats an external SIGKILL: catalogers swallow per-manifest cancellation, so what resolved so far survives.
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	pkgs, err := catalog.Catalog(ctx, opts.Path, catalog.Options{
		SkipVersionLookup:      opts.SkipVersionLookup,
		NoExec:                 opts.NoExec,
		Trust:                  opts.Trust,
		MaxDepth:               opts.MaxDepth,
		ReportCargoReplacement: true,
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	if ctx.Err() != nil {
		fmt.Fprintf(os.Stderr, "ossprey: scan deadline (%s) reached; emitting %d component(s) cataloged so far\n", opts.Timeout, len(pkgs))
	}

	abs, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("resolve scan path: %w", err)
	}
	host, _ := os.Hostname() // best-effort; empty hostname is acceptable

	// Fallback only: an ADO agent checks out into ".../1/s", so CI names it instead.
	return buildSBOM(ctx, pkgs, ossbom.Environment{Path: abs, MachineName: host}, filepath.Base(abs)), nil
}

// runImage catalogues a container image. The SBOM names the image where a
// path scan names the directory.
func runImage(ctx context.Context, opts Options) (*ossbom.SBOM, error) {
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	pkgs, info, err := catalog.CatalogImage(ctx, opts.Image, catalog.ImageOptions{
		Source:   opts.ImageSource,
		Platform: opts.ImagePlatform,
		Trust:    opts.Trust,
	})
	if err != nil {
		return nil, fmt.Errorf("catalog image: %w", err)
	}
	if opts.Progress != nil {
		id := info.ManifestDigest
		if id == "" {
			id = info.ID
		}
		fmt.Fprintf(opts.Progress, "ossprey: read image %s from %s (%s), %d component(s)\n", opts.Image, info.Source, id, len(pkgs))
	}
	if ctx.Err() != nil {
		fmt.Fprintf(os.Stderr, "ossprey: scan deadline (%s) reached; emitting %d component(s) cataloged so far\n", opts.Timeout, len(pkgs))
	}
	host, _ := os.Hostname()
	return buildSBOM(ctx, pkgs, ossbom.Environment{Path: opts.Image, MachineName: host}, imageProject(opts.Image)), nil
}

// imageProject names an image for the dashboard: an archive or layout by its
// file name, a reference by its repository without tag or digest.
func imageProject(ref string) string {
	if _, err := os.Stat(ref); err == nil {
		return filepath.Base(ref)
	}
	repo, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return repo
}

// buildSBOM turns catalogued packages into an SBOM for scanEnv, with project
// as the name when neither CI nor the environment names one.
func buildSBOM(ctx context.Context, pkgs []catalog.Package, scanEnv ossbom.Environment, project string) *ossbom.SBOM {
	env.Overlay(&scanEnv)
	identity.Stamp(&scanEnv)
	if scanEnv.Project == "" {
		scanEnv.Project = project
	}
	sbom := ossbom.New(scanEnv)
	sbom.Name = scanEnv.Project

	for _, p := range pkgs {
		// Dropped here rather than in the catalog so that every consumer of
		// the SBOM — the submission, `--local`, `-o` — sees the same thing:
		// a trusted package is not sent anywhere. Never silently, though; a
		// scan that quietly checked less than it catalogued is what OSS-2001's
		// warnings exist to prevent.
		if p.Trusted {
			warn.Add(ctx, TrustedEntry(p.Type, p.Name, p.Version))
			continue
		}
		c := ossbom.Component{
			Name:       p.Name,
			Version:    p.Version,
			Type:       p.Type,
			Source:     p.Source,
			Location:   p.Locations,
			Qualifiers: p.Qualifiers,
		}
		// Flag locally-defined packages (uv path/workspace sources, poetry path
		// deps) so the platform can filter them before scanning (OSS-1389). The
		// flag rides in metadata because it round-trips through the OSSBOM the
		// platform parses from `--local` output.
		if p.Local {
			c.Metadata = map[string]any{"local": true}
		}
		// The image layers the package's files came from; Location holds the
		// install path inside the image.
		if len(p.Layers) > 0 {
			c.Metadata = map[string]any{"layers": p.Layers}
		}
		sbom.AddComponent(c)
	}

	return sbom
}

// TrustedEntry is the warning recorded for a package left out of a scan
// because its source is trusted. One class for every path that drops one, so
// scan, pre-commit and the forwarders count them the same way.
func TrustedEntry(ecosystem, name, version string) warn.Entry {
	id := name
	if version != "" {
		id += "@" + version
	}
	return warn.Entry{
		Class: "trusted-source",
		One:   fmt.Sprintf("%s (%s) is from a trusted source; not checked or sent", id, ecosystem),
		Many:  "%d packages are from trusted sources; not checked or sent (OSSPREY_VERBOSE=1 lists them)",
		Item:  fmt.Sprintf("%s (%s)", id, ecosystem),
	}
}

// InjectTestVulnerability appends a fake malware finding against the first component.
// Mirrors v1 --dry-run-malicious behavior.
func InjectTestVulnerability(sbom *ossbom.SBOM) error {
	if len(sbom.Components) == 0 {
		return ErrNoComponents
	}
	sbom.AddVulnerability(ossbom.NewMalwareVulnerability(
		"TEST-2024-0001",
		sbom.Components[0].Purl(),
		"This is a test vulnerability added in dry-run-malicious mode",
	))
	return nil
}

// MalwareSummary is the human-facing rendering of a scan's findings, split by
// whether they fail. The wording lives here rather than at the call sites so
// the verdict text and the exit decision cannot drift apart between scan,
// check, init and the install forwarder.
type MalwareSummary struct {
	// Failing is one v1-style line per finding at or above the floor.
	Failing []string
	// Informational is one line per finding below it, reported but not fatal.
	Informational []string
	Detected      []alert.Finding
}

func (s MalwareSummary) Alert() []alert.Finding { return s.Detected }

// MalwareReports renders a scanned SBOM's findings and reports whether any of
// them fail at the given floor.
//
// A finding below the floor is reported but does not make the scan fail; see
// internal/severity. A finding the API could not grade fails at every floor, so
// an older server that sends no severity behaves exactly as before.
func MalwareReports(sbom *ossbom.SBOM, floor severity.Level) (MalwareSummary, bool) {
	var summary MalwareSummary
	for _, v := range sbom.Vulnerabilities {
		eco, name, version := parsePurl(v.Purl)
		// Sanitised here rather than at each format call: the purl is API data on
		// every path out of this loop, including the failing one.
		eco, name, version = apitext.OneLine(eco), apitext.OneLine(name), apitext.OneLine(version)
		if severity.Parse(v.Severity).FailsAt(floor) {
			summary.Failing = append(summary.Failing,
				fmt.Sprintf("WARNING: %s:%s contains malware. Remediate this immediately", name, version))
			summary.Detected = append(summary.Detected, alert.Finding{Name: name, Version: version, Ecosystem: eco})
			continue
		}
		summary.Informational = append(summary.Informational,
			fmt.Sprintf("%s:%s was flagged for information only: %s",
				name, version, apitext.OneLine(v.Description)))
	}
	return summary, len(summary.Failing) > 0
}

// TooLargePolicy is the user's response to a package the platform reports it
// could not verify: too large (a TOO_LARGE finding) or failed to analyse (an
// ANALYSIS_FAILED finding). The platform alone decides either; the CLI never
// measures a package itself.
type TooLargePolicy string

const (
	// TooLargeBlock fails the run or refuses the install. Opt-in.
	TooLargeBlock TooLargePolicy = "block"
	// TooLargeWarn prints each package as a warning and fails nothing. The
	// default: only malware blocks unless the user opts into more.
	TooLargeWarn TooLargePolicy = "warn"
	// TooLargeAllow treats the package as unchecked, like an unsupported one.
	TooLargeAllow TooLargePolicy = "allow"
)

// ParseTooLargePolicy reads a policy; empty is TooLargeWarn. Anything else is
// an error, never a quiet fallback: a typo must not turn an opted-in gate off.
func ParseTooLargePolicy(s string) (TooLargePolicy, error) {
	return parsePolicy(s, TooLargeWarn, "a too-large")
}

// UnavailablePolicy is the user's response to a package the known-malware
// lookup could not read data for (`unavailable` from /malware/check). Same
// values and default (warn) as TooLargePolicy, set separately because the
// cause differs: an outage on the platform's side, not a property of the
// package.
type UnavailablePolicy string

const (
	// UnavailableBlock fails the run. Opt-in.
	UnavailableBlock UnavailablePolicy = "block"
	// UnavailableWarn prints each package as a warning and fails nothing. The default.
	UnavailableWarn UnavailablePolicy = "warn"
	// UnavailableAllow treats the package as unchecked and says so only when verbose.
	UnavailableAllow UnavailablePolicy = "allow"
)

// ParseUnavailablePolicy reads a policy; empty is UnavailableWarn. Anything
// else is an error, as for ParseTooLargePolicy.
func ParseUnavailablePolicy(s string) (UnavailablePolicy, error) {
	return parsePolicy(s, UnavailableWarn, "an unavailable")
}

// parsePolicy reads block, warn or allow (empty is def) into either policy type.
func parsePolicy[P ~string](s string, def P, what string) (P, error) {
	switch p := strings.ToLower(strings.TrimSpace(s)); p {
	case "":
		return def, nil
	case "block", "warn", "allow":
		return P(p), nil
	}
	return "", fmt.Errorf("%q is not %s policy (want block, warn or allow)", s, what)
}

// UnverifiedReports renders one line per package the platform could not
// verify: over the analysis size limit (ossbom.FindingTooLarge), then those
// whose analysis failed (ossbom.FindingAnalysisFailed), with the platform's
// reason. Both go through the too-large policy; under block every gate that
// reads a verdict fails closed on a non-empty result.
func UnverifiedReports(sbom *ossbom.SBOM) []string {
	var lines []string
	for _, f := range sbom.TooLarge() {
		lines = append(lines, fmt.Sprintf("%s is too large for Ossprey to verify and was not checked for malware", packageID(f.Purl)))
	}
	for _, f := range sbom.AnalysisFailed() {
		why := f.Description
		if strings.TrimSpace(why) == "" {
			why = f.Reason
		}
		line := packageID(f.Purl) + " could not be analysed by Ossprey and was not checked for malware"
		if why = apitext.OneLine(why); why != "" {
			line += ": " + why
		}
		lines = append(lines, line)
	}
	return lines
}

// packageID renders a purl as "name:version (ecosystem)" for a terminal line.
func packageID(purl string) string {
	eco, name, version := parsePurl(purl)
	eco, name, version = apitext.OneLine(eco), apitext.OneLine(name), apitext.OneLine(version)
	id := name
	if version != "" {
		id += ":" + version
	}
	if eco != "" {
		id += " (" + eco + ")"
	}
	return id
}

// parsePurl splits a PURL like "pkg:pypi/foo@1.2.3" into its ecosystem, name
// and version. Any part the string doesn't carry comes back empty.
//
// The real parser does the work: it percent-decodes (an npm scope is spelled
// "%40scope" per the spec) and drops qualifiers and subpaths, which a
// hand-rolled split would leave glued to the version. Our own purls carry
// qualifiers only for foreign crates, but the purls here come back from the
// API, so parsing what the spec allows rather than what we happen to send is
// the safer side.
func parsePurl(purl string) (ecosystem, name, version string) {
	if p, err := packageurl.FromString(purl); err == nil && p.Name != "" {
		name = p.Name
		if p.Namespace != "" {
			// npm scopes and the like live in the namespace; users know the
			// package as the two joined ("@scope/pkg").
			name = p.Namespace + "/" + name
		}
		return p.Type, name, p.Version
	}
	// Not a well-formed PURL. Rather than render "WARNING: : contains malware"
	// at someone, salvage a name and version from whatever came back.
	s := strings.TrimPrefix(purl, "pkg:")
	if before, after, ok := strings.Cut(s, "/"); ok {
		ecosystem, s = before, after
	}
	// An npm scope puts an '@' at the *start* of the name, so the version
	// delimiter is the last '@' — and only when it isn't that leading one.
	if i := strings.LastIndex(s, "@"); i > 0 {
		return ecosystem, s[:i], s[i+1:]
	}
	return ecosystem, s, ""
}
