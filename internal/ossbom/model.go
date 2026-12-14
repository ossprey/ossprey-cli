package ossbom

import (
	"sort"
	"time"
)

const (
	formatTag      = "OSSBOM"
	specVersion    = "1.0"
	creatorDefault = "ossprey-cli-v2"

	defaultVulnType      = "Malware"
	defaultVulnReference = "Unknown"
)

type Environment struct {
	GithubRepo  string `json:"github_repo,omitempty"`
	GithubOrg   string `json:"github_org,omitempty"`
	Branch      string `json:"branch,omitempty"`
	MachineName string `json:"machine_name,omitempty"`
	ProductEnv  string `json:"product_env,omitempty"`
	Project     string `json:"project,omitempty"`
	Path        string `json:"path,omitempty"`
	// Person names who ran the command; see internal/identity.
	Person string `json:"person,omitempty"`
	// Agent is the coding agent the command ran under, e.g. "claude-code".
	Agent string `json:"agent,omitempty"`
	// AgentSession is that agent's session id, when the agent exports one.
	AgentSession string `json:"agent_session,omitempty"`
}

type Component struct {
	Name     string         `json:"name"`
	Version  string         `json:"version"`
	Type     string         `json:"type"`
	Source   []string       `json:"source"`
	Env      []string       `json:"env"`
	Location []string       `json:"location"`
	Metadata map[string]any `json:"metadata"`
	// Qualifiers are purl qualifiers, as in the Python ossbom Component.
	Qualifiers map[string]string `json:"qualifiers,omitempty"`
}

type Vulnerability struct {
	ID          string `json:"id"`
	Purl        string `json:"purl"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Reference   string `json:"reference"`
	// Severity grades the finding; see internal/severity. Empty on findings the
	// API could not grade and on responses from a server that predates it,
	// both of which parse to severity.Unknown and therefore fail.
	Severity string `json:"severity,omitempty"`
}

// NewMalwareVulnerability returns a Vulnerability with sensible defaults
// (type=Malware, reference=Unknown). Use when constructing locally; the
// API path leaves these to the server.
func NewMalwareVulnerability(id, purl, description string) Vulnerability {
	return Vulnerability{
		ID:          id,
		Purl:        purl,
		Type:        defaultVulnType,
		Description: description,
		Reference:   defaultVulnReference,
	}
}

func (s *SBOM) AddVulnerability(v Vulnerability) {
	s.Vulnerabilities = append(s.Vulnerabilities, v)
}

type SBOM struct {
	Name            string          `json:"name"`
	Created         string          `json:"created"`
	Creators        []string        `json:"creators"`
	Version         string          `json:"version"`
	Format          string          `json:"format"`
	Env             Environment     `json:"env"`
	Components      []Component     `json:"components"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Findings        []Finding       `json:"findings,omitempty"`
	// FailingSeverityFloor is the floor the API graded this scan at, taken from
	// the scan response envelope and set here so it reaches the -o output. Empty
	// on a local or dry-run SBOM and on a server that served none; see
	// severity.ParseFloor for what an empty or unreadable value falls back to.
	FailingSeverityFloor string `json:"failing_severity_floor,omitempty"`

	dedupe map[string]int
}

func New(env Environment) *SBOM {
	return &SBOM{
		Created:         time.Now().UTC().Format(time.RFC3339),
		Creators:        []string{creatorDefault},
		Version:         specVersion,
		Format:          formatTag,
		Env:             env,
		Components:      []Component{},
		Vulnerabilities: []Vulnerability{},
		dedupe:          map[string]int{},
	}
}

// normalize keeps empty collections non-nil so they marshal as [] and {}, not null.
func (c *Component) normalize() {
	if c.Source == nil {
		c.Source = []string{}
	}
	if c.Env == nil {
		c.Env = []string{}
	}
	if c.Location == nil {
		c.Location = []string{}
	}
	if c.Metadata == nil {
		c.Metadata = map[string]any{}
	}
}

// AddComponent merges into the SBOM, deduping on its purl.
func (s *SBOM) AddComponent(c Component) {
	c.normalize()
	key := c.Purl()
	if idx, ok := s.dedupe[key]; ok {
		s.Components[idx].Source = mergeUnique(s.Components[idx].Source, c.Source)
		s.Components[idx].Location = mergeUnique(s.Components[idx].Location, c.Location)
		return
	}
	s.dedupe[key] = len(s.Components)
	s.Components = append(s.Components, c)
}

func mergeUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, v := range a {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, v := range b {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// Sort components by (name, version) — matches v1 deterministic output.
func (s *SBOM) Sort() {
	sort.Slice(s.Components, func(i, j int) bool {
		if s.Components[i].Name != s.Components[j].Name {
			return s.Components[i].Name < s.Components[j].Name
		}
		if s.Components[i].Version != s.Components[j].Version {
			return s.Components[i].Version < s.Components[j].Version
		}
		return s.Components[i].qualifierString() < s.Components[j].qualifierString()
	})
}

// Finding is a component the scan recorded but did not check.
type Finding struct {
	Purl string `json:"purl"`
	Type string `json:"type"`
	// Description and Reason say why, as text for a person and as a code
	// (`timed_out`); only TOO_LARGE and ANALYSIS_FAILED carry a Reason.
	Description string `json:"description,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// Mirrors the platform's SKIP_FINDING_TYPES.
var unscannedTypes = map[string]bool{"NOT_FOUND": true, "UNSUPPORTED": true, "LOOKUP_ONLY": true}

// FindingTooLarge marks a package the platform would not download or unpack
// because it exceeds the analysis size limit (OSS-1588). It is deliberately
// not in unscannedTypes: padding a package past the limit is an evasion an
// attacker controls, so every gate treats it as a failure to verify, never
// as an unchecked package that may pass through.
const FindingTooLarge = "TOO_LARGE"

// FindingAnalysisFailed marks a package the platform tried and failed to
// analyse (it timed out, its worker failed, its registry was down) while the
// rest of the scan completed (OSS-2929). Treated exactly as TOO_LARGE: a
// failure to verify, never an unchecked package that may pass, since an
// attacker may be able to provoke the failure.
const FindingAnalysisFailed = "ANALYSIS_FAILED"

// ReasonReadOnly is the Reason on an ANALYSIS_FAILED finding for a package a
// read-only member asked about that Ossprey holds no result for: the service
// refused to start a scan (403 `read_only`), so the package has no verdict.
// It rides the ANALYSIS_FAILED policy rather than one of its own because that
// is what the CLI already does with a package nobody checked.
const ReasonReadOnly = "read_only"

// ReadOnlyMessage is what a read-only refusal says when the service sent no
// message of its own. Worded as the service words it.
const ReadOnlyMessage = "Ossprey has no result for this package yet, and a read-only member can't start a scan. Ask a member or admin of your team to scan it."

// MarkReadOnly records every component as not scanned because the service
// refused a read-only member's request outright: one ANALYSIS_FAILED finding
// per component, with ReasonReadOnly and the service's message.
func (s *SBOM) MarkReadOnly(message string) {
	if message == "" {
		message = ReadOnlyMessage
	}
	for _, c := range s.Components {
		s.Findings = append(s.Findings, Finding{
			Purl:        c.Purl(),
			Type:        FindingAnalysisFailed,
			Description: message,
			Reason:      ReasonReadOnly,
		})
	}
}

// Unverified counts the components no verdict covers: the unscanned ones plus
// those too large to verify or whose analysis failed. A clean line counts only
// what is left, so a package let through by the user's policy is never claimed
// as checked.
func (s *SBOM) Unverified() int {
	// Counted per purl: one component can carry several skip findings.
	seen := map[string]bool{}
	for _, f := range s.Findings {
		if unscannedTypes[f.Type] || f.Type == FindingTooLarge || f.Type == FindingAnalysisFailed {
			seen[f.Purl] = true
		}
	}
	return min(len(seen), len(s.Components))
}

// TooLarge returns the TOO_LARGE findings, one per purl, in response order.
func (s *SBOM) TooLarge() []Finding { return s.findingsOfType(FindingTooLarge) }

// AnalysisFailed returns the ANALYSIS_FAILED findings, one per purl, in
// response order, leaving out any purl that is also TOO_LARGE so no package
// is reported twice.
func (s *SBOM) AnalysisFailed() []Finding {
	tooLarge := map[string]bool{}
	for _, f := range s.TooLarge() {
		tooLarge[f.Purl] = true
	}
	var out []Finding
	for _, f := range s.findingsOfType(FindingAnalysisFailed) {
		if !tooLarge[f.Purl] {
			out = append(out, f)
		}
	}
	return out
}

func (s *SBOM) findingsOfType(typ string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, f := range s.Findings {
		if f.Type != typ || seen[f.Purl] {
			continue
		}
		seen[f.Purl] = true
		out = append(out, f)
	}
	return out
}

// Unscanned counts the components the scan did not check. Clamped, because a
// backend that expands one submitted purl into several can report more skips
// than this SBOM has components.
func (s *SBOM) Unscanned() int {
	n := 0
	for _, f := range s.Findings {
		if unscannedTypes[f.Type] {
			n++
		}
	}
	return min(n, len(s.Components))
}
