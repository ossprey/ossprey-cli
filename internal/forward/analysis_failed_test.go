package forward

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/check"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/scan"
)

func analysisFailedSBOM(withMalware bool) func(context.Context, check.Options) (*ossbom.SBOM, error) {
	return func(context.Context, check.Options) (*ossbom.SBOM, error) {
		s := ossbom.New(ossbom.Environment{})
		s.AddComponent(ossbom.Component{Name: "slow", Version: "1.0.0", Type: "npm"})
		s.AddComponent(ossbom.Component{Name: "fine", Version: "1.0.0", Type: "npm"})
		s.Findings = []ossbom.Finding{{
			Purl: "pkg:npm/slow@1.0.0", Type: ossbom.FindingAnalysisFailed,
			Description: "The scan timed out.\n\x1b[31mforged", Reason: "timed_out",
		}}
		if withMalware {
			s.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
		}
		return s, nil
	}
}

// ANALYSIS_FAILED follows the too-large policy: block refuses the install,
// naming the package with the platform's reason on one line.
func TestRun_AnalysisFailedBlockRefusesTheInstall(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, analysisFailedSBOM(false))
	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "slow@1.0.0"}, OnTooLarge: policyOf(scan.TooLargeBlock),
	})
	if !errors.Is(err, ErrUnverified) || errors.Is(err, ErrBlocked) || ex.called {
		t.Fatalf("err = %v, called = %v; want ErrUnverified and no install", err, ex.called)
	}
	if want := "Error: WARNING: slow:1.0.0 (npm) could not be analysed by Ossprey and was not checked for malware: The scan timed out."; !strings.Contains(out, want) {
		t.Errorf("missing %q:\n%s", want, out)
	}
	if strings.Contains(out, "\x1b[31mforged") || strings.Contains(out, "out.\n") {
		t.Errorf("API text was not made one line:\n%q", out)
	}
	if !strings.Contains(out, "a package Ossprey could not verify was not installed") {
		t.Errorf("no refusal line:\n%s", out)
	}
}

// warn installs with a warning and leaves the package out of the clean count.
func TestRun_AnalysisFailedWarnInstalls(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, analysisFailedSBOM(false))
	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "slow@1.0.0", "fine@1.0.0"}, OnTooLarge: policyOf(scan.TooLargeWarn),
	})
	if err != nil || !ex.called {
		t.Fatalf("err = %v, called = %v; want the install to run", err, ex.called)
	}
	for _, want := range []string{
		"ossprey: warning: slow:1.0.0 (npm) could not be analysed by Ossprey",
		"(policy: OSSPREY_ON_TOO_LARGE=warn)",
		"no malware found in 1 of 2 packages",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// Malware still wins, under any policy.
func TestRun_MalwareBesideAnalysisFailedBlocksAsMalware(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, analysisFailedSBOM(true))
	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "slow@1.0.0", "fine@1.0.0"}, OnTooLarge: policyOf(scan.TooLargeAllow),
	})
	if !errors.Is(err, ErrBlocked) || errors.Is(err, ErrUnverified) || ex.called {
		t.Fatalf("err = %v, called = %v; want ErrBlocked and no install", err, ex.called)
	}
	if !strings.Contains(out, "contains malware") {
		t.Errorf("no malware report:\n%s", out)
	}
}
