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

func policyOf(p scan.TooLargePolicy) TooLargePolicyFunc {
	return func() (scan.TooLargePolicy, error) { return p, nil }
}

func tooLargeSBOM(withMalware bool) func(context.Context, check.Options) (*ossbom.SBOM, error) {
	return func(context.Context, check.Options) (*ossbom.SBOM, error) {
		s := ossbom.New(ossbom.Environment{})
		s.AddComponent(ossbom.Component{Name: "huge", Version: "1.0.0", Type: "npm"})
		s.AddComponent(ossbom.Component{Name: "fine", Version: "1.0.0", Type: "npm"})
		s.Findings = []ossbom.Finding{{Purl: "pkg:npm/huge@1.0.0", Type: ossbom.FindingTooLarge}}
		if withMalware {
			s.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
		}
		return s, nil
	}
}

// With no policy set, a package too large to verify is a warning and the
// install runs: only malware blocks by default.
func TestRun_TooLargeWarnsByDefault(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, tooLargeSBOM(false))

	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "huge@1.0.0", "fine@1.0.0"},
	})
	if err != nil || !ex.called {
		t.Fatalf("err = %v, called = %v; want the install to run", err, ex.called)
	}
	if !strings.Contains(out, "ossprey: warning: huge:1.0.0 (npm) is too large for Ossprey to verify") {
		t.Errorf("too-large package not named:\n%s", out)
	}
}

// Under the opt-in block policy a package too large to verify is refused, fail
// closed. It is not the malware report, and never the clean or "unchecked" line.
func TestRun_TooLargeBlockRefusesTheInstall(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, tooLargeSBOM(false))

	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "huge@1.0.0", "fine@1.0.0"}, OnTooLarge: policyOf(scan.TooLargeBlock),
	})
	if !errors.Is(err, ErrUnverified) || errors.Is(err, ErrBlocked) {
		t.Fatalf("err: got %v, want ErrUnverified alone", err)
	}
	if ex.called {
		t.Fatal("a refused install must not run the manager")
	}
	for _, want := range []string{
		"Error: WARNING: huge:1.0.0 (npm) is too large for Ossprey to verify",
		"ossprey: blocked `npm install huge@1.0.0 fine@1.0.0`: a package Ossprey could not verify was not installed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"no malware found", "MALWARE", "malicious", "forwarding"} {
		if strings.Contains(out, never) {
			t.Errorf("must not print %q:\n%s", never, out)
		}
	}
}

// Malware always blocks, under every policy and with none set, and wins over a
// too-large package in the same install: the exit stays the malware one, and
// the too-large package is still named, allow included.
func TestRun_MalwareAndTooLargeBlocksAsMalware(t *testing.T) {
	for name, policy := range map[string]TooLargePolicyFunc{
		"default": nil,
		"block":   policyOf(scan.TooLargeBlock),
		"warn":    policyOf(scan.TooLargeWarn),
		"allow":   policyOf(scan.TooLargeAllow),
	} {
		t.Run(name, func(t *testing.T) {
			ex := &stubExec{}
			swap(t, ex.fn, tooLargeSBOM(true))

			out, err := quietOutput(t, context.Background(), Options{
				Bin: "npm", Args: []string{"install", "huge@1.0.0", "fine@1.0.0"}, OnTooLarge: policy,
			})
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("err: got %v, want ErrBlocked", err)
			}
			if errors.Is(err, ErrUnverified) {
				t.Fatalf("err: got %v, malware must win over ErrUnverified", err)
			}
			if ex.called {
				t.Fatal("a blocked install must not run the manager")
			}
			if !strings.Contains(out, "contains malware") {
				t.Errorf("malware not reported:\n%s", out)
			}
			if name != "allow" && !strings.Contains(out, "huge:1.0.0 (npm) is too large") {
				t.Errorf("too-large package not named:\n%s", out)
			}
		})
	}
}

// Malware with no too-large package blocks under every policy too.
func TestRun_MalwareBlocksUnderEveryTooLargePolicy(t *testing.T) {
	for _, policy := range []TooLargePolicyFunc{nil, policyOf(scan.TooLargeBlock), policyOf(scan.TooLargeWarn), policyOf(scan.TooLargeAllow)} {
		ex := &stubExec{}
		swap(t, ex.fn, func(context.Context, check.Options) (*ossbom.SBOM, error) {
			s := ossbom.New(ossbom.Environment{})
			s.AddComponent(ossbom.Component{Name: "fine", Version: "1.0.0", Type: "npm"})
			s.AddVulnerability(ossbom.NewMalwareVulnerability("V1", "pkg:npm/fine@1.0.0", "bad"))
			return s, nil
		})
		if _, err := quietOutput(t, context.Background(), Options{Bin: "npm", Args: []string{"install", "fine@1.0.0"}, OnTooLarge: policy}); !errors.Is(err, ErrBlocked) || ex.called {
			t.Fatalf("err = %v, called = %v; want ErrBlocked and no install", err, ex.called)
		}
	}
}

// Under block, a too-large package on a bare install, where every other
// component went unchecked, still refuses rather than taking the "checked
// none" path.
func TestRun_TooLargeOnAManifestInstallIsNotUnchecked(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, cleanSBOM)
	swapScan(t, func(context.Context, scanRequest) (*ossbom.SBOM, error) {
		s := ossbom.New(ossbom.Environment{})
		s.AddComponent(ossbom.Component{Name: "huge", Version: "1.0.0", Type: "npm"})
		s.Findings = []ossbom.Finding{{Purl: "pkg:npm/huge@1.0.0", Type: ossbom.FindingTooLarge}}
		return s, nil
	})
	if _, err := quietOutput(t, context.Background(), Options{Bin: "npm", Args: []string{"install"}, OnTooLarge: policyOf(scan.TooLargeBlock)}); !errors.Is(err, ErrUnverified) {
		t.Fatalf("err: got %v, want ErrUnverified", err)
	}
	if ex.called {
		t.Fatal("a refused install must not run the manager")
	}
}

// The clean line never counts a too-large package as checked, whatever the
// policy let through.
func TestCleanVerdictDoesNotCountTooLarge(t *testing.T) {
	s, _ := tooLargeSBOM(false)(context.Background(), check.Options{})
	if v, ok := CleanVerdict(s, 0, ""); !ok || v != "no malware found in 1 of 2 packages" {
		t.Errorf("CleanVerdict = %q, %v", v, ok)
	}
	s.Findings = append(s.Findings, ossbom.Finding{Purl: "pkg:npm/fine@1.0.0", Type: ossbom.FindingTooLarge})
	if v, ok := CleanVerdict(s, 0, ""); ok {
		t.Errorf("CleanVerdict = %q, true; want no verdict when nothing was checked", v)
	}
}

// warn names the package and installs; allow installs and says nothing at
// the default level. Neither claims the package was checked.
func TestRun_TooLargePolicies(t *testing.T) {
	for _, tc := range []struct {
		policy scan.TooLargePolicy
		want   string
	}{
		{scan.TooLargeWarn, "ossprey: warning: huge:1.0.0 (npm) is too large for Ossprey to verify and was not checked for malware (policy: OSSPREY_ON_TOO_LARGE=warn)\n" +
			"ossprey: no malware found in 1 of 2 packages (2 requested + 0 dependencies), forwarding to npm\n"},
		{scan.TooLargeAllow, "ossprey: no malware found in 1 of 2 packages (2 requested + 0 dependencies), forwarding to npm\n"},
	} {
		t.Run(string(tc.policy), func(t *testing.T) {
			ex := &stubExec{}
			swap(t, ex.fn, tooLargeSBOM(false))
			out, err := quietOutput(t, context.Background(), Options{
				Bin: "npm", Args: []string{"install", "huge@1.0.0", "fine@1.0.0"}, OnTooLarge: policyOf(tc.policy),
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !ex.called {
				t.Fatal("the install did not run")
			}
			if out != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", out, tc.want)
			}
		})
	}
}

// warn does not soften malware: the block stands and the package is named.
func TestRun_TooLargeWarnBesideMalwareStillBlocks(t *testing.T) {
	ex := &stubExec{}
	swap(t, ex.fn, tooLargeSBOM(true))
	out, err := quietOutput(t, context.Background(), Options{
		Bin: "npm", Args: []string{"install", "huge@1.0.0", "fine@1.0.0"}, OnTooLarge: policyOf(scan.TooLargeWarn),
	})
	if !errors.Is(err, ErrBlocked) || ex.called {
		t.Fatalf("err = %v, called = %v; want ErrBlocked and no install", err, ex.called)
	}
	if !strings.Contains(out, "ossprey: warning: huge:1.0.0 (npm) is too large") {
		t.Errorf("too-large package not named:\n%s", out)
	}
}

// An unreadable OSSPREY_ON_TOO_LARGE is read only at the gate: a command the
// forwarder does not check still runs, while a checked install is refused
// with the policy's error before the manager runs.
func TestRun_BadTooLargePolicyFailsOnlyAtTheGate(t *testing.T) {
	bad := TooLargePolicyFunc(func() (scan.TooLargePolicy, error) {
		return "", errors.New("OSSPREY_ON_TOO_LARGE: unknown policy")
	})

	ex := &stubExec{}
	swap(t, ex.fn, func(context.Context, check.Options) (*ossbom.SBOM, error) {
		t.Error("npm run build must not be checked")
		return nil, nil
	})
	if err := Run(context.Background(), Options{Bin: "npm", Args: []string{"run", "build"}, OnTooLarge: bad}); err != nil {
		t.Fatalf("npm run build: err = %v, want forwarded", err)
	}
	if !ex.called || strings.Join(ex.args, " ") != "run build" {
		t.Fatalf("npm run build was not forwarded: called = %v, args = %q", ex.called, ex.args)
	}

	ex = &stubExec{}
	swap(t, ex.fn, tooLargeSBOM(false))
	_, err := quietOutput(t, context.Background(), Options{Bin: "npm", Args: []string{"install", "fine@1.0.0"}, OnTooLarge: bad})
	if err == nil || !strings.Contains(err.Error(), "OSSPREY_ON_TOO_LARGE") || errors.Is(err, ErrUnverified) {
		t.Fatalf("gated install: err = %v, want the policy error", err)
	}
	if ex.called {
		t.Fatal("a gated install with an unreadable policy must not run the manager")
	}
}
