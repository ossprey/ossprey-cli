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

// scan and check fail a package too large to verify with exit 2 (an error),
// keeping exit 1 for malware alone, and never print the clean line. The report
// is written first and says too_large, never clean.
func TestTooLargeFailsScanAndCheck(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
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

			var tl errTooLarge
			if !errors.As(err, &tl) {
				t.Fatalf("err = %v, want errTooLarge (exit 2)", err)
			}
			if !strings.Contains(err.Error(), "too large for Ossprey to verify") {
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
