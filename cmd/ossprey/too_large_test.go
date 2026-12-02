package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/scan"
)

// tooLargeAPI answers a submit with left-pad marked TOO_LARGE, plus a malware
// finding on it when malware is set.
func tooLargeAPI(t *testing.T, malware bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"components":      []any{},
			"vulnerabilities": []any{},
			"findings":        []map[string]string{{"purl": leftPadPurl, "type": "TOO_LARGE"}},
		}
		if malware {
			resp["vulnerabilities"] = []map[string]string{{"id": "OSSPREY-TEST-0001", "purl": leftPadPurl, "type": "Malware"}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// With no policy set, scan and check warn about a package too large to verify
// and pass: only malware fails by default. The package is never counted as
// checked, and the report says unverified, never clean.
func TestTooLargeWarnsByDefaultOnScanAndCheck(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("OSSPREY_ON_TOO_LARGE", "")
	url := tooLargeAPI(t, false)

	for _, tc := range []struct {
		name string
		run  func(report string) error
	}{
		{"scan", func(report string) error {
			return runScan(t, npmProject(t), "--url", url, "--api-key", "k", "--report", report)
		}},
		{"check", func(report string) error {
			return runCheck(t, "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k", "--report", report)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verdict bytes.Buffer
			old := verdictOut
			verdictOut = &verdict
			t.Cleanup(func() { verdictOut = old })

			report := filepath.Join(t.TempDir(), "report.json")
			var err error
			stdout := captureStdout(t, func() { err = tc.run(report) })
			if err != nil {
				t.Fatalf("err = %v, want success under the default policy", err)
			}
			if want := "Warning: left-pad:1.3.0 (npm) is too large for Ossprey to verify"; !strings.Contains(verdict.String(), want) {
				t.Errorf("verdict output = %q, want %q", verdict.String(), want)
			}
			if !strings.Contains(stdout, "No malware found in 0 of 1 packages") {
				t.Errorf("clean line must not count the package as checked, stdout = %q", stdout)
			}
			if r := readReport(t, report); r.Verdict != scan.VerdictUnverified || len(r.TooLarge) != 1 {
				t.Errorf("report = %+v, want verdict unverified with too_large", r)
			}
		})
	}
}

// Under the opt-in block policy (the environment for scan, the flag for
// check), scan and check fail a package too large to verify with exit 2 (an
// error), keeping exit 1 for malware alone, and never print the clean line.
// The report is written first and says too_large, never clean.
func TestTooLargeBlockFailsScanAndCheck(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	url := tooLargeAPI(t, false)

	for _, tc := range []struct {
		name string
		run  func(report string) error
	}{
		{"scan", func(report string) error {
			t.Setenv("OSSPREY_ON_TOO_LARGE", "block")
			return runScan(t, npmProject(t), "--url", url, "--api-key", "k", "--report", report)
		}},
		{"check", func(report string) error {
			return runCheck(t, "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k", "--report", report, "--on-too-large", "block")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verdict bytes.Buffer
			old := verdictOut
			verdictOut = &verdict
			t.Cleanup(func() { verdictOut = old })

			report := filepath.Join(t.TempDir(), "report.json")
			var err error
			stdout := captureStdout(t, func() { err = tc.run(report) })

			var tl errUnverified
			if !errors.As(err, &tl) {
				t.Fatalf("err = %v, want errUnverified (exit 2)", err)
			}
			if !strings.Contains(err.Error(), "Ossprey could not verify 1 package") {
				t.Errorf("err = %q", err)
			}
			if want := "Error: WARNING: left-pad:1.3.0 (npm) is too large for Ossprey to verify"; !strings.Contains(verdict.String(), want) {
				t.Errorf("verdict output = %q, want %q", verdict.String(), want)
			}
			if strings.Contains(stdout+verdict.String(), "No malware found") {
				t.Errorf("a too-large run claimed to be clean:\n%s%s", stdout, verdict.String())
			}
			r := readReport(t, report)
			if r.Verdict != scan.VerdictTooLarge || len(r.TooLarge) != 1 || r.TooLarge[0].Name != "left-pad" {
				t.Errorf("report = %+v, want verdict too_large naming left-pad", r)
			}
		})
	}
}

// warn and allow let scan and check pass, never claim the package was checked,
// and write an "unverified" report with too_large filled. The flag beats the
// environment.
func TestTooLargePolicyOnScanAndCheck(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("OSSPREY_ON_TOO_LARGE", "block")
	url := tooLargeAPI(t, false)

	for _, policy := range []string{"warn", "allow"} {
		for _, tc := range []struct {
			name string
			run  func(report string) error
		}{
			{"scan", func(report string) error {
				return runScan(t, npmProject(t), "--url", url, "--api-key", "k", "--report", report, "--on-too-large", policy)
			}},
			{"check", func(report string) error {
				return runCheck(t, "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k", "--report", report, "--on-too-large", policy)
			}},
		} {
			t.Run(policy+"/"+tc.name, func(t *testing.T) {
				var verdict bytes.Buffer
				old := verdictOut
				verdictOut = &verdict
				t.Cleanup(func() { verdictOut = old })

				report := filepath.Join(t.TempDir(), "report.json")
				var err error
				stdout := captureStdout(t, func() { err = tc.run(report) })
				if err != nil {
					t.Fatalf("err = %v, want success under %s", err, policy)
				}
				warned := strings.Contains(verdict.String(), "Warning: left-pad:1.3.0 (npm) is too large for Ossprey to verify")
				if warned != (policy == "warn") {
					t.Errorf("warning printed = %v under %s:\n%s", warned, policy, verdict.String())
				}
				if !strings.Contains(stdout, "No malware found in 0 of 1 packages") {
					t.Errorf("clean line must not count the package as checked, stdout = %q", stdout)
				}
				if r := readReport(t, report); r.Verdict != scan.VerdictUnverified || len(r.TooLarge) != 1 {
					t.Errorf("report = %+v, want verdict unverified with too_large", r)
				}
			})
		}
	}
}

// An unreadable policy is an error before anything is scanned, from the flag
// or the environment, never a quiet allow.
func TestTooLargePolicyRejectsTyposEarly(t *testing.T) {
	isolateConfig(t)
	url := unreachableAPI(t)
	if err := runCheck(t, "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k", "--on-too-large", "ignore"); err == nil || !strings.Contains(err.Error(), "--on-too-large") {
		t.Errorf("flag typo: err = %v", err)
	}
	t.Setenv("OSSPREY_ON_TOO_LARGE", "alow")
	if err := runScan(t, npmProject(t), "--url", url, "--api-key", "k"); err == nil || !strings.Contains(err.Error(), "OSSPREY_ON_TOO_LARGE") {
		t.Errorf("env typo: err = %v", err)
	}
	// The flag overrides a bad environment value.
	if p, err := resolveTooLargePolicy("warn"); err != nil || p != scan.TooLargeWarn {
		t.Errorf("flag over env = %q, %v", p, err)
	}
	// The wrappers read it too, at the gate, except where nothing is gated.
	if _, err := wrapperTooLargePolicy(false)(); err == nil {
		t.Error("wrapper accepted a typo")
	}
	if p, err := wrapperTooLargePolicy(true)(); err != nil || p != scan.TooLargeWarn {
		t.Errorf("passive wrapper = %q, %v; want the default and no error", p, err)
	}
}

// Malware always exits 1 through main, under every too-large policy and with
// none set, and beside a too-large package it wins over block's 2. The report
// says malware, and the too-large package is still named (allow names it only
// when verbose).
func TestMalwareAndTooLargeExitsAsMalware(t *testing.T) {
	project := npmProject(t)
	url := tooLargeAPI(t, true)

	for _, policy := range []string{"", "block", "warn", "allow"} {
		t.Run("policy="+policy, func(t *testing.T) {
			report := filepath.Join(t.TempDir(), "report.json")
			res := runMain(t, project, []string{"OSSPREY_ON_TOO_LARGE=" + policy}, "scan", ".", "--url", url, "--api-key", "k", "--report", report)
			if res.code != 1 {
				t.Fatalf("exit = %d, want 1 (malware)\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
			}
			if policy != "allow" && !strings.Contains(res.stdout, "left-pad:1.3.0 (npm) is too large for Ossprey to verify") {
				t.Errorf("the too-large package must still be named beside the malware verdict:\n%s", res.stdout)
			}
			if r := readReport(t, report); r.Verdict != scan.VerdictMalware {
				t.Errorf("report verdict = %q, want %q", r.Verdict, scan.VerdictMalware)
			}
		})
	}
}

// allow is quiet by default and names the package under OSSPREY_VERBOSE.
func TestTooLargeAllowNamesThePackageWhenVerbose(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	url := tooLargeAPI(t, false)

	for _, verbose := range []string{"", "1"} {
		t.Run("verbose="+verbose, func(t *testing.T) {
			t.Setenv("OSSPREY_VERBOSE", verbose)
			var verdict bytes.Buffer
			old := verdictOut
			verdictOut = &verdict
			t.Cleanup(func() { verdictOut = old })

			var err error
			captureStdout(t, func() {
				err = runCheck(t, "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k", "--on-too-large", "allow")
			})
			if err != nil {
				t.Fatalf("err = %v, want success under allow", err)
			}
			named := strings.Contains(verdict.String(), "Note: left-pad:1.3.0 (npm) is too large for Ossprey to verify")
			if named != (verbose == "1") {
				t.Errorf("package named = %v with OSSPREY_VERBOSE=%q:\n%s", named, verbose, verdict.String())
			}
		})
	}
}
