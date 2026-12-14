package brewscan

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

// A formula source a reader cannot have scanned has no verdict, so the
// OSSPREY_ON_TOO_LARGE policy decides: warn runs brew with the message and
// the source named, block refuses brew.
func TestRun_ReadOnlyFollowsTheUnverifiedPolicy(t *testing.T) {
	for _, policy := range []scan.TooLargePolicy{scan.TooLargeWarn, scan.TooLargeBlock} {
		t.Run(string(policy), func(t *testing.T) {
			t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir())
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"code":"read_only","message":"`+readOnlyMsg+`"}`)
			}))
			t.Cleanup(srv.Close)
			fakeBrewAPI(t, map[string]string{"jq": "https://github.com/jqlang/jq/releases/download/jq-1/jq.tar.gz"}, nil, "")
			c := stub(t, false)
			checkFn = check.Run
			err := Run(context.Background(), Options{
				Args: []string{"install", "jq"}, APIURL: srv.URL, APIKey: "k",
				OnTooLarge: func() (scan.TooLargePolicy, error) { return policy, nil },
			})
			out := errOut.(*bytes.Buffer).String()
			if !strings.Contains(out, "ossprey: "+readOnlyMsg) || !strings.Contains(out, "jqlang/jq:"+sha+" (github) was not scanned") {
				t.Errorf("output:\n%s", out)
			}
			if strings.Contains(out, "could not scan formulae") {
				t.Errorf("a refusal is not a failed scan:\n%s", out)
			}
			if policy == scan.TooLargeBlock {
				if !errors.Is(err, forward.ErrUnverified) || len(c.handoffs)+len(c.execs) != 0 {
					t.Fatalf("err = %v, handoffs = %v; want brew refused", err, c.handoffs)
				}
				return
			}
			if err != nil || len(c.handoffs)+len(c.execs) != 1 {
				t.Fatalf("err = %v, handoffs = %v; want brew run once", err, c.handoffs)
			}
		})
	}
}
