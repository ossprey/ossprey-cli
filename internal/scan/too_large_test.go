package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/severity"
)

func tooLargeSBOM() *ossbom.SBOM {
	s := ossbom.New(ossbom.Environment{})
	s.AddComponent(ossbom.Component{Name: "huge", Version: "1.0.0", Type: "npm"})
	s.AddComponent(ossbom.Component{Name: "fine", Version: "1.0.0", Type: "npm"})
	s.Findings = []ossbom.Finding{{Purl: "pkg:npm/huge@1.0.0", Type: ossbom.FindingTooLarge}}
	return s
}

// A too-large package gets its own verdict and key, so a consumer cannot read
// the run as clean, and the existing keys keep their meaning.
func TestNewReportUnverified(t *testing.T) {
	r := NewReport(tooLargeSBOM(), severity.FailingFloor, TooLargeBlock)
	if r.Verdict != VerdictTooLarge {
		t.Errorf("verdict = %q, want %q", r.Verdict, VerdictTooLarge)
	}
	if len(r.Findings) != 0 || r.Unscanned != 0 {
		t.Errorf("findings/unscanned = %d/%d, want 0/0", len(r.Findings), r.Unscanned)
	}
	if len(r.TooLarge) != 1 || r.TooLarge[0].Name != "huge" || r.TooLarge[0].Version != "1.0.0" ||
		r.TooLarge[0].Ecosystem != "npm" || r.TooLarge[0].Type != "TOO_LARGE" {
		t.Fatalf("too_large = %+v", r.TooLarge)
	}

	blob, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(blob, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["verdict"]) != `"too_large"` {
		t.Errorf("verdict JSON = %s", raw["verdict"])
	}
	if _, ok := raw["too_large"]; !ok {
		t.Errorf("no too_large key in %s", blob)
	}
	if string(raw["findings"]) != "[]" {
		t.Errorf("findings JSON = %s, want []", raw["findings"])
	}
}

// Malware still decides the verdict; the too-large package is listed anyway.
func TestNewReportMalwareWinsOverTooLarge(t *testing.T) {
	s := tooLargeSBOM()
	s.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
	r := NewReport(s, severity.FailingFloor, TooLargeBlock)
	if r.Verdict != VerdictMalware || len(r.TooLarge) != 1 {
		t.Errorf("verdict/too_large = %q/%d, want malware/1", r.Verdict, len(r.TooLarge))
	}
}

// Absent on any other scan, so a consumer that predates the key sees no change.
func TestReportOmitsTooLargeWhenNone(t *testing.T) {
	s := ossbom.New(ossbom.Environment{})
	s.AddComponent(ossbom.Component{Name: "fine", Version: "1.0.0", Type: "npm"})
	blob, err := json.Marshal(NewReport(s, severity.FailingFloor, TooLargeBlock))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "too_large") {
		t.Errorf("too_large present on a clean report: %s", blob)
	}
}

// The purl is API text bound for a terminal.
func TestUnverifiedReportsSanitisesAPIText(t *testing.T) {
	s := ossbom.New(ossbom.Environment{})
	s.Findings = []ossbom.Finding{{Purl: "pkg:npm/evil%0A%1B%5B31mforged@1.0.0", Type: ossbom.FindingTooLarge}}
	lines := UnverifiedReports(s)
	if len(lines) != 1 {
		t.Fatalf("lines = %q", lines)
	}
	if strings.ContainsAny(lines[0], "\n\x1b") {
		t.Errorf("control characters survived: %q", lines[0])
	}
	if !strings.Contains(lines[0], "too large for Ossprey to verify") {
		t.Errorf("line = %q", lines[0])
	}
}

// Under warn or allow the run does not fail, but the report is never clean:
// "unverified", with too_large still filled. Malware still wins.
func TestNewReportUnverifiedPolicies(t *testing.T) {
	for _, p := range []TooLargePolicy{TooLargeWarn, TooLargeAllow} {
		r := NewReport(tooLargeSBOM(), severity.FailingFloor, p)
		if r.Verdict != VerdictUnverified || len(r.TooLarge) != 1 {
			t.Errorf("%s: verdict/too_large = %q/%d, want unverified/1", p, r.Verdict, len(r.TooLarge))
		}
		s := tooLargeSBOM()
		s.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
		if r := NewReport(s, severity.FailingFloor, p); r.Verdict != VerdictMalware || len(r.TooLarge) != 1 {
			t.Errorf("%s with malware: verdict/too_large = %q/%d", p, r.Verdict, len(r.TooLarge))
		}
	}
}

func TestParseTooLargePolicy(t *testing.T) {
	for in, want := range map[string]TooLargePolicy{"": TooLargeWarn, "block": TooLargeBlock, " Warn ": TooLargeWarn, "ALLOW": TooLargeAllow} {
		if got, err := ParseTooLargePolicy(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"off", "ignore", "1", "allow-all"} {
		if got, err := ParseTooLargePolicy(bad); err == nil {
			t.Errorf("%q = %q, want an error", bad, got)
		}
	}
}

func analysisFailedSBOM() *ossbom.SBOM {
	s := ossbom.New(ossbom.Environment{})
	s.AddComponent(ossbom.Component{Name: "slow", Version: "1.0.0", Type: "npm"})
	s.Findings = []ossbom.Finding{{
		Purl: "pkg:npm/slow@1.0.0", Type: ossbom.FindingAnalysisFailed, Description: "The scan timed out.", Reason: "timed_out",
	}}
	return s
}

// ANALYSIS_FAILED gets its own key, keeping too_large to its meaning, and its
// own verdict under block; warn and allow share "unverified". With a too-large
// package too, the verdict stays too_large for consumers that know only it.
func TestNewReportAnalysisFailed(t *testing.T) {
	r := NewReport(analysisFailedSBOM(), severity.FailingFloor, TooLargeBlock)
	if r.Verdict != VerdictAnalysisFailed || len(r.TooLarge) != 0 {
		t.Errorf("verdict/too_large = %q/%d, want analysis_failed/0", r.Verdict, len(r.TooLarge))
	}
	if len(r.AnalysisFailed) != 1 || r.AnalysisFailed[0].Name != "slow" || r.AnalysisFailed[0].Reason != "timed_out" ||
		r.AnalysisFailed[0].Description != "The scan timed out." || r.AnalysisFailed[0].Type != "ANALYSIS_FAILED" {
		t.Fatalf("analysis_failed = %+v", r.AnalysisFailed)
	}
	blob, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"analysis_failed":[{`) || !strings.Contains(string(blob), `"reason":"timed_out"`) {
		t.Errorf("report JSON = %s", blob)
	}

	for _, p := range []TooLargePolicy{TooLargeWarn, TooLargeAllow} {
		if r := NewReport(analysisFailedSBOM(), severity.FailingFloor, p); r.Verdict != VerdictUnverified {
			t.Errorf("%s: verdict = %q, want unverified", p, r.Verdict)
		}
	}

	both := tooLargeSBOM()
	both.Findings = append(both.Findings, analysisFailedSBOM().Findings...)
	if r := NewReport(both, severity.FailingFloor, TooLargeBlock); r.Verdict != VerdictTooLarge || len(r.AnalysisFailed) != 1 {
		t.Errorf("both: verdict/analysis_failed = %q/%d, want too_large/1", r.Verdict, len(r.AnalysisFailed))
	}
	both.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
	if r := NewReport(both, severity.FailingFloor, TooLargeBlock); r.Verdict != VerdictMalware {
		t.Errorf("malware: verdict = %q", r.Verdict)
	}
}

// The reason falls back when the platform sent no description, and API text
// is made one line.
func TestUnverifiedReportsAnalysisFailed(t *testing.T) {
	s := analysisFailedSBOM()
	s.Findings = append(s.Findings, ossbom.Finding{Purl: "pkg:npm/other@2.0.0", Type: ossbom.FindingAnalysisFailed, Reason: "worker_failed\n\x1b[2J"})
	lines := UnverifiedReports(s)
	want := []string{
		"slow:1.0.0 (npm) could not be analysed by Ossprey and was not checked for malware: The scan timed out.",
		"other:2.0.0 (npm) could not be analysed by Ossprey and was not checked for malware: worker_failed",
	}
	if len(lines) != 2 || lines[0] != want[0] || !strings.HasPrefix(lines[1], want[1]) || strings.ContainsAny(lines[1], "\n\x1b") {
		t.Errorf("lines = %q", lines)
	}
}

func TestParseUnavailablePolicy(t *testing.T) {
	for in, want := range map[string]UnavailablePolicy{"": UnavailableWarn, "block": UnavailableBlock, " Warn ": UnavailableWarn, "ALLOW": UnavailableAllow} {
		if got, err := ParseUnavailablePolicy(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	got, err := ParseUnavailablePolicy("off")
	if err == nil {
		t.Fatalf("%q = %q, want an error", "off", got)
	}
	if !strings.Contains(err.Error(), "not an unavailable policy") {
		t.Errorf("error %q does not name the policy", err)
	}
}
