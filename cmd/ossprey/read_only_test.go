package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
	"github.com/ossprey/ossprey-cli/internal/scan"
)

const readOnlyMsg = "Ossprey has no result for this package yet, and a read-only member can't start a scan. Ask a member or admin of your team to scan it."

// roleAPI refuses every scan with a 403 carrying the given org code, as the
// service does for a read-only member. Nothing is enqueued, so a status poll
// is a test failure.
func roleAPI(t *testing.T, code, message string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s after a refusal", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"status":"FAILED","code":"`+code+`","message":"`+message+`","error":"`+message+`"}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A read-only refusal is treated as a package with no verdict, under the
// policy that already governs one (--on-too-large / OSSPREY_ON_TOO_LARGE):
// the service's message once, the package named as not scanned, warn passes,
// block fails with exit 2, allow names nothing but the message. The report
// lists the package under analysis_failed with reason read_only.
func TestReadOnlyFollowsTheUnverifiedPolicy(t *testing.T) {
	isolateConfig(t)
	t.Setenv("NO_COLOR", "1")
	url := roleAPI(t, "read_only", readOnlyMsg)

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

				out := verdict.String()
				if strings.Count(out, readOnlyMsg) != 1 {
					t.Errorf("the service's message must be printed once:\n%s", out)
				}
				line := "left-pad:1.3.0 (npm) was not scanned: Ossprey has no result for it yet"
				r := readReport(t, report)
				if len(r.AnalysisFailed) != 1 || r.AnalysisFailed[0].Name != "left-pad" || r.AnalysisFailed[0].Reason != ossbom.ReasonReadOnly {
					t.Errorf("report = %+v, want analysis_failed naming left-pad with reason read_only", r)
				}
				switch policy {
				case "block":
					var ue errUnverified
					if !errors.As(err, &ue) {
						t.Fatalf("err = %v, want errUnverified (exit 2)", err)
					}
					if !strings.Contains(out, "Error: WARNING: "+line) {
						t.Errorf("verdict output = %q", out)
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
					if warned := strings.Contains(out, "Warning: "+line); warned != (policy == "warn") {
						t.Errorf("warning printed = %v under %s:\n%s", warned, policy, out)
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

// Through main, a reader gets the exit codes a package with no verdict
// already gets: 0 under the default warn, 2 under block. A forwarder installs
// under warn and refuses under block, before the real manager runs.
func TestReadOnlyExitCodes(t *testing.T) {
	url := roleAPI(t, "read_only", readOnlyMsg)
	for _, tc := range []struct {
		name      string
		env       []string
		args      []string
		want      int
		installed bool
	}{
		{"scan default", nil, []string{"scan", ".", "--url", url, "--api-key", "k"}, 0, false},
		{"scan block", []string{"OSSPREY_ON_TOO_LARGE=block"}, []string{"scan", ".", "--url", url, "--api-key", "k"}, 2, false},
		{"check default", nil, []string{"check", "-e", "npm", "left-pad@1.3.0", "--url", url, "--api-key", "k"}, 0, false},
		{"npm install default", []string{"OSSPREY_API_URL=" + url, "OSSPREY_API_KEY=k"}, []string{"npm", "install", "left-pad@1.3.0"}, 0, true},
		{"npm install block", []string{"OSSPREY_API_URL=" + url, "OSSPREY_API_KEY=k", "OSSPREY_ON_TOO_LARGE=block"}, []string{"npm", "install", "left-pad@1.3.0"}, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Cleared first so a policy in the developer's own shell cannot
			// turn a default case into a block; a case's own value wins.
			env := append([]string{"OSSPREY_ON_TOO_LARGE="}, tc.env...)
			if tc.args[0] == "npm" {
				env = append(env, "PATH="+fakeManagerDir(t, "npm", 0))
			}
			res := runMain(t, npmProject(t), env, tc.args...)
			if res.code != tc.want {
				t.Fatalf("exit = %d, want %d\nstdout:\n%s\nstderr:\n%s", res.code, tc.want, res.stdout, res.stderr)
			}
			all := res.stdout + res.stderr
			if !strings.Contains(all, readOnlyMsg) || !strings.Contains(all, "left-pad:1.3.0 (npm) was not scanned") {
				t.Errorf("the message and the unscanned package must be named:\n%s", all)
			}
			if strings.Contains(all, "ossprey login") {
				t.Errorf("a read-only refusal is not a credential problem:\n%s", all)
			}
			if tc.args[0] == "npm" {
				if ran := strings.Contains(res.stdout, "FAKE-MANAGER-RAN"); ran != tc.installed {
					t.Errorf("manager ran = %v, want %v\nstdout:\n%s", ran, tc.installed, res.stdout)
				}
			}
		})
	}
}

// A forbidden action names the role, keeps the error exit (2) a refused
// credential already had, and does not send the user to sign in again. A
// forwarder stops before the manager, as it does on any platform error.
func TestForbiddenNamesTheRole(t *testing.T) {
	url := roleAPI(t, "forbidden", "You do not have permission to do that.")
	for _, tc := range []struct {
		name string
		env  []string
		args []string
	}{
		{"scan", nil, []string{"scan", ".", "--url", url, "--api-key", "k"}},
		{"npm install", []string{"OSSPREY_API_URL=" + url, "OSSPREY_API_KEY=k"}, []string{"npm", "install", "left-pad@1.3.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Cleared first so a policy in the developer's own shell cannot
			// turn a default case into a block; a case's own value wins.
			env := append([]string{"OSSPREY_ON_TOO_LARGE="}, tc.env...)
			if tc.args[0] == "npm" {
				env = append(env, "PATH="+fakeManagerDir(t, "npm", 0))
			}
			res := runMain(t, npmProject(t), env, tc.args...)
			if res.code != 2 {
				t.Fatalf("exit = %d, want 2\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, "your role in your Ossprey organisation doesn't allow this action") {
				t.Errorf("stderr does not name the role:\n%s", res.stderr)
			}
			if strings.Contains(res.stderr, "ossprey login") || strings.Contains(res.stdout, "FAKE-MANAGER-RAN") {
				t.Errorf("stdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
			}
		})
	}
}

// The pre-commit hook reads /malware/check, which a reader may use. Should
// the service ever refuse it as read_only, every staged package is unchecked
// and the hook's own --on-unavailable policy decides, as for any package the
// lookup could not check: warn by default, block opt-in. forbidden fails open
// with the role named, as the hook does on any other error.
func TestPrecommitRoleRefusals(t *testing.T) {
	isolateConfig(t)
	t.Setenv("OSSPREY_API_KEY", "")
	stage := twoStagedPackages()
	for _, tc := range []struct {
		name, code, policy string
		exit               int
		want               []string
	}{
		{"read_only warns by default", "read_only", "", 0, []string{
			"ossprey: warning: evil-pkg@1.2.3 (npm, from package-lock.json) was not checked for malware: " + readOnlyMsg,
			"ossprey: warning: rails@7.1.0 (gem, from Gemfile.lock) was not checked for malware: " + readOnlyMsg,
		}},
		{"read_only under block refuses the commit", "read_only", "block", 2, []string{"commit blocked", "evil-pkg@1.2.3"}},
		{"forbidden fails open", "forbidden", "block", 0, []string{
			"malware check unavailable (your role in your Ossprey organisation doesn't allow this action", "allowing commit",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OSSPREY_ON_UNAVAILABLE", tc.policy)
			msg := readOnlyMsg
			if tc.code == "forbidden" {
				msg = "You do not have permission to do that."
			}
			url := roleAPI(t, tc.code, msg)
			stubPrecommit(t, stage, nil)
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), url, "key", "", false, &out); code != tc.exit {
				t.Fatalf("exit = %d, want %d; output:\n%s", code, tc.exit, out.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output missing %q:\n%s", w, out.String())
				}
			}
		})
	}
}

// init carries on without a key when the role may not create one, as it does
// on any key failure, but names the role and does not point at the dashboard,
// where the same role cannot create one either.
func TestCreateCIKeyForbiddenNamesTheRole(t *testing.T) {
	url := roleAPI(t, "forbidden", "You do not have permission to do that.")
	var key *client.APIKey
	stderr := captureStderr(t, func() { key = createCIKey(context.Background(), url, "jwt", "", time.Hour) })
	if key != nil {
		t.Fatalf("key = %v, want none", key)
	}
	if !strings.Contains(stderr, "your role in your Ossprey organisation doesn't allow this action") || strings.Contains(stderr, "You can create one") {
		t.Errorf("stderr:\n%s", stderr)
	}
}
