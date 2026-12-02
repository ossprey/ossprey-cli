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

// analysisFailedAPI answers a submit with left-pad marked ANALYSIS_FAILED,
// plus a malware finding on it when malware is set.
func analysisFailedAPI(t *testing.T, malware bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"components":      []any{},
			"vulnerabilities": []any{},
			"findings": []map[string]string{{
				"purl": leftPadPurl, "type": "ANALYSIS_FAILED",
				"description": "The scan timed out.", "reason": "timed_out",
			}},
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

// ANALYSIS_FAILED goes through the too-large policy: block fails scan and
// check (exit 2), warn passes with a warning; neither claims the package was
// checked, and the report lists it under analysis_failed with its reason.
func TestAnalysisFailedFollowsThePolicy(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	url := analysisFailedAPI(t, false)

	for _, policy := range []string{"block", "warn", "allow"} {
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

				line := "left-pad:1.3.0 (npm) could not be analysed by Ossprey and was not checked for malware: The scan timed out."
				r := readReport(t, report)
				if len(r.AnalysisFailed) != 1 || r.AnalysisFailed[0].Name != "left-pad" || r.AnalysisFailed[0].Reason != "timed_out" || len(r.TooLarge) != 0 {
					t.Errorf("report = %+v, want analysis_failed naming left-pad with its reason", r)
				}
				switch policy {
				case "block":
					var ue errUnverified
					if !errors.As(err, &ue) {
						t.Fatalf("err = %v, want errUnverified (exit 2)", err)
					}
					if !strings.Contains(verdict.String(), "Error: WARNING: "+line) {
						t.Errorf("verdict output = %q", verdict.String())
					}
					if strings.Contains(stdout, "No malware found") {
						t.Errorf("a blocked run claimed to be clean: %s", stdout)
					}
					if r.Verdict != scan.VerdictAnalysisFailed {
						t.Errorf("verdict = %q, want analysis_failed", r.Verdict)
					}
				default:
					if err != nil {
						t.Fatalf("err = %v, want success under %s", err, policy)
					}
					if warned := strings.Contains(verdict.String(), "Warning: "+line); warned != (policy == "warn") {
						t.Errorf("warning printed = %v under %s:\n%s", warned, policy, verdict.String())
					}
					if !strings.Contains(stdout, "No malware found in 0 of 1 packages") {
						t.Errorf("clean line must not count the package as checked, stdout = %q", stdout)
					}
					if r.Verdict != scan.VerdictUnverified {
						t.Errorf("verdict = %q, want unverified", r.Verdict)
					}
				}
			})
		}
	}
}

// Through main: block exits 2, and malware beside it still exits 1.
func TestAnalysisFailedExitCodes(t *testing.T) {
	for _, tc := range []struct {
		malware bool
		want    int
	}{{false, 2}, {true, 1}} {
		project := npmProject(t)
		url := analysisFailedAPI(t, tc.malware)
		res := runMain(t, project, []string{"OSSPREY_ON_TOO_LARGE=block"}, "scan", ".", "--url", url, "--api-key", "k")
		if res.code != tc.want {
			t.Errorf("malware=%v: exit = %d, want %d\nstdout:\n%s\nstderr:\n%s", tc.malware, res.code, tc.want, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stdout, "left-pad:1.3.0 (npm) could not be analysed by Ossprey") {
			t.Errorf("malware=%v: the package must be named:\n%s", tc.malware, res.stdout)
		}
	}
}
