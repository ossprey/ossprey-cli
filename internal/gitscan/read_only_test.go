package gitscan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/check"
	"github.com/ossprey/ossprey-cli/internal/forward"
	"github.com/ossprey/ossprey-cli/internal/scan"
)

const readOnlyMsg = "Ossprey has no result for this package yet, and a read-only member can't start a scan. Ask a member or admin of your team to scan it."

// readOnlyAPI refuses every scan as the service refuses a read-only member's
// request for a repo it holds no result for.
func readOnlyAPI(t *testing.T) string {
	t.Helper()
	t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"code":"read_only","message":"`+readOnlyMsg+`"}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A repo a reader cannot have scanned is a repo with no verdict: the
// OSSPREY_ON_TOO_LARGE policy decides, as for one the platform could not
// analyse. warn (the default) runs git with the message and the repo named;
// block refuses git.
func TestRun_ReadOnlyFollowsTheUnverifiedPolicy(t *testing.T) {
	for _, policy := range []scan.TooLargePolicy{scan.TooLargeWarn, scan.TooLargeBlock} {
		t.Run(string(policy), func(t *testing.T) {
			fakeGitHub(t)
			url := readOnlyAPI(t)
			c := stub(t, false)
			checkFn = check.Run
			err := Run(context.Background(), Options{
				Args: []string{"clone", "https://github.com/o/pub"}, APIURL: url, APIKey: "k",
				OnTooLarge: func() (scan.TooLargePolicy, error) { return policy, nil },
			})
			out := errOut.(*bytes.Buffer).String()
			if !strings.Contains(out, "ossprey: "+readOnlyMsg) || !strings.Contains(out, "o/pub:"+sha+" (github) was not scanned") {
				t.Errorf("output:\n%s", out)
			}
			if strings.Contains(out, "no malware found") || strings.Contains(out, "could not scan") {
				t.Errorf("a refusal is neither clean nor a failed lookup:\n%s", out)
			}
			if policy == scan.TooLargeBlock {
				if !errors.Is(err, forward.ErrUnverified) || len(c.handoffs)+len(c.execs) != 0 {
					t.Fatalf("err = %v, handoffs = %v; want git refused", err, c.handoffs)
				}
				return
			}
			if err != nil || len(c.handoffs) != 1 {
				t.Fatalf("err = %v, handoffs = %v; want git run once", err, c.handoffs)
			}
		})
	}
}
