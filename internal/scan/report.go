package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/severity"
)

// The verdicts a Report can carry. They are part of the file's contract with
// whatever reads it — CI glue of any flavour — so treat them as API.
//
// The report is where the CLI's responsibility to CI ends: it states what was
// found. Turning that into a Markdown table, a pull-request comment, a job
// summary or an annotation belongs to the consumer, not here. Resist adding
// rendering or vendor-specific output to this package however convenient it
// would be for one caller: `ossprey/gh-action` is only the first consumer, and
// a CLI carrying features that exist solely for GitHub Actions is worse for
// everyone else who has to install it.
// Verdict is a named string so the compiler can tell one apart from any other
// string, while marshalling to exactly the same JSON value.
type Verdict string

const (
	VerdictClean   Verdict = "clean"
	VerdictMalware Verdict = "malware"
	VerdictSkipped Verdict = "skipped"
	// VerdictInformational is a scan whose only findings are below the failing
	// severity floor. Its own verdict for the same reason "skipped" is: the scan
	// did find something and said so, and a consumer that renders it as "no
	// malware found" is hiding a finding we deliberately surfaced. Consumers
	// that only know clean/malware/skipped should treat it as non-failing.
	VerdictInformational Verdict = "informational"
	// VerdictTooLarge is a scan that flagged nothing as malware but could not
	// verify at least one package because it is over the platform's size
	// limit; TooLarge lists them. It fails the run (exit 2), since padding a
	// package past the limit is an evasion, so a consumer must never read it
	// as clean. Malware still wins the verdict when both are present, and
	// TooLarge is filled either way.
	VerdictTooLarge Verdict = "too_large"
	// VerdictAnalysisFailed is the same outcome under block when no package
	// was too large but the platform failed to analyse at least one;
	// AnalysisFailed lists them. Fails the run (exit 2). A consumer that
	// predates it should fail on it as it does on too_large.
	VerdictAnalysisFailed Verdict = "analysis_failed"
	// VerdictUnverified is the outcome under the warn or allow policy: no
	// malware was flagged, a package was too large to verify or failed to
	// analyse, and the user chose not to fail on it. Non-failing (exit 0), but
	// never "clean", since TooLarge or AnalysisFailed names packages nobody
	// checked.
	VerdictUnverified Verdict = "unverified"
)

// Finding is one package the scan reported on (a malware finding, or an entry
// in TooLarge), pre-split so a consumer doesn't have to parse PURLs to render
// "name @ version".
type Finding struct {
	Purl      string `json:"purl"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	ID        string `json:"id,omitempty"`
	Type      string `json:"type,omitempty"`
	// Severity grades the finding (Info, Low, Medium, High, Critical). Empty
	// when the API could not grade it, which counts as failing. Which levels sit
	// below the floor depends on the account's setting, not on this list.
	Severity    string `json:"severity,omitempty"`
	Description string `json:"description,omitempty"`
	Reference   string `json:"reference,omitempty"`
	// Reason is the platform's code for a package it could not analyse
	// (`timed_out`), set only in AnalysisFailed. Free-form.
	Reason string `json:"reason,omitempty"`
}

// Skip explains a quota-exhausted scan (verdict "skipped").
type Skip struct {
	Message string `json:"message"`
	ResetAt string `json:"reset_at,omitempty"`
}

// Report is the machine-readable verdict written by `--report`. It exists
// because the human output on stdout is not parseable and the full OSSBOM
// (`-o`) is both large and shaped for the platform rather than for CI glue —
// and because stdout itself is spoken for: `--local` puts the OSSBOM there,
// so nothing else may.
//
// Findings is always non-nil so `jq '.findings | length'` works on a clean
// scan too, and it holds only findings that fail: a consumer counting it to
// say "N malicious packages" stays correct without knowing what a severity is.
// Findings below the failing floor go in Informational instead, which is
// omitted when empty so a consumer that predates it sees no change.
type Report struct {
	Verdict    Verdict `json:"verdict"`
	Project    string  `json:"project,omitempty"`
	Path       string  `json:"path,omitempty"`
	Components int     `json:"components"`
	// Unscanned is how many of Components the platform did not check. Omitted
	// when zero, so a consumer that predates it sees no change on a full scan.
	Unscanned     int       `json:"unscanned,omitempty"`
	Findings      []Finding `json:"findings"`
	Informational []Finding `json:"informational,omitempty"`
	// TooLarge lists packages the platform could not verify because they are
	// over its size limit. Omitted when empty, so a consumer that predates it
	// sees no change on any other scan.
	TooLarge []Finding `json:"too_large,omitempty"`
	// AnalysisFailed lists packages the platform tried and failed to analyse,
	// with its reason. Kept apart from TooLarge so neither name misleads, and
	// omitted when empty like it.
	AnalysisFailed []Finding `json:"analysis_failed,omitempty"`
	Skipped        *Skip     `json:"skipped,omitempty"`
}

// NewReport summarises a scanned SBOM: "malware" when any finding is at or
// above the failing severity floor, "too_large" when none is but a package was
// too large to verify, "informational" when it found only findings
// below it, "clean" when it found nothing. Findings are split across the two
// arrays by the same floor that decides the exit code, so a caller that lowers
// the floor cannot end up with a report that disagrees with its own exit status.
//
// policy decides what a package the platform could not verify does to the
// verdict: under block "too_large" when any was too large, else
// "analysis_failed"; "unverified" under warn or allow. TooLarge and
// AnalysisFailed are filled either way.
func NewReport(sbom *ossbom.SBOM, floor severity.Level, policy TooLargePolicy) Report {
	r := Report{
		Verdict:    VerdictClean,
		Project:    sbom.Env.Project,
		Path:       sbom.Env.Path,
		Components: len(sbom.Components),
		Unscanned:  sbom.Unscanned(),
		Findings:   []Finding{},
	}
	for _, v := range sbom.Vulnerabilities {
		eco, name, version := parsePurl(v.Purl)
		f := Finding{
			Purl:        v.Purl,
			Ecosystem:   eco,
			Name:        name,
			Version:     version,
			ID:          v.ID,
			Type:        v.Type,
			Severity:    v.Severity,
			Description: v.Description,
			Reference:   v.Reference,
		}
		if severity.Parse(v.Severity).FailsAt(floor) {
			r.Findings = append(r.Findings, f)
			continue
		}
		r.Informational = append(r.Informational, f)
	}
	for _, tl := range sbom.TooLarge() {
		eco, name, version := parsePurl(tl.Purl)
		r.TooLarge = append(r.TooLarge, Finding{
			Purl: tl.Purl, Ecosystem: eco, Name: name, Version: version, Type: tl.Type,
		})
	}
	for _, af := range sbom.AnalysisFailed() {
		eco, name, version := parsePurl(af.Purl)
		r.AnalysisFailed = append(r.AnalysisFailed, Finding{
			Purl: af.Purl, Ecosystem: eco, Name: name, Version: version, Type: af.Type,
			Description: af.Description, Reason: af.Reason,
		})
	}
	unverified := len(r.TooLarge) + len(r.AnalysisFailed)
	switch {
	case len(r.Findings) > 0:
		r.Verdict = VerdictMalware
	case unverified > 0 && (policy == TooLargeWarn || policy == TooLargeAllow):
		r.Verdict = VerdictUnverified
	case len(r.TooLarge) > 0:
		r.Verdict = VerdictTooLarge
	case len(r.AnalysisFailed) > 0:
		r.Verdict = VerdictAnalysisFailed
	case len(r.Informational) > 0:
		r.Verdict = VerdictInformational
	}
	return r
}

// SkippedReport summarises a scan the API declined to run (quota exhausted).
// The verdict is deliberately neither clean nor malware: nothing was checked,
// and a consumer must not report "no malware found" off the back of it.
func SkippedReport(sbom *ossbom.SBOM, floor severity.Level, message, resetAt string) Report {
	// The policy only picks a verdict, and this one is overwritten.
	r := NewReport(sbom, floor, TooLargeBlock)
	r.Verdict = VerdictSkipped
	r.Skipped = &Skip{Message: message, ResetAt: resetAt}
	return r
}

// WriteReport writes r as JSON to path, creating parent directories.
func WriteReport(path string, r Report) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create report directory: %w", err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		f.Close()
		return fmt.Errorf("write report: %w", err)
	}
	// Closed explicitly rather than deferred, and its error is returned: this
	// file is what CI reads the verdict from, so a failed flush (a full disk,
	// say) has to surface instead of leaving a truncated report behind that
	// parses as something else.
	if err := f.Close(); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
