package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

const readOnlyBody = `{"status":"FAILED","code":"read_only","message":"Ossprey has no result for this package yet, and a read-only member can't start a scan. Ask a member or admin of your team to scan it.","error":"Ossprey has no result for this package yet, and a read-only member can't start a scan. Ask a member or admin of your team to scan it."}`

const forbiddenBody = `{"status":"FAILED","code":"forbidden","message":"You do not have permission to do that.","error":"You do not have permission to do that."}`

// respond serves one fixed status and body for every request, counting them.
func respond(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func oneComponent() ossbom.MiniBOM {
	s := ossbom.New(ossbom.Environment{})
	s.AddComponent(ossbom.Component{Name: "left-pad", Version: "1.3.0", Type: "npm"})
	return s.ToMiniBOM()
}

// A 403 is read by its org code: read_only and forbidden are about the
// caller's role, everything else is still a rejected credential. Neither role
// refusal is retried, and neither tells the user to sign in again.
func TestValidate_403IsReadByItsCode(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		check  func(t *testing.T, err error)
	}{
		{"read_only carries the service's message", http.StatusForbidden, readOnlyBody, func(t *testing.T, err error) {
			var ro *ErrReadOnly
			if !errors.As(err, &ro) || !strings.HasPrefix(ro.Message, "Ossprey has no result for this package yet") {
				t.Fatalf("err = %T %v, want *ErrReadOnly with the service's message", err, err)
			}
		}},
		{"read_only with no message falls back to the contract text", http.StatusForbidden, `{"code":"read_only"}`, func(t *testing.T, err error) {
			var ro *ErrReadOnly
			if !errors.As(err, &ro) || ro.Message != ossbom.ReadOnlyMessage {
				t.Fatalf("err = %T %v, want *ErrReadOnly with the fallback", err, err)
			}
		}},
		{"forbidden names the role", http.StatusForbidden, forbiddenBody, func(t *testing.T, err error) {
			var fb *ErrForbidden
			if !errors.As(err, &fb) {
				t.Fatalf("err = %T %v, want *ErrForbidden", err, err)
			}
			if strings.Contains(err.Error(), "ossprey login") {
				t.Errorf("a role refusal must not send the user to sign in again: %v", err)
			}
			if want := "your role in your Ossprey organisation doesn't allow this action: You do not have permission to do that."; err.Error() != want {
				t.Errorf("err = %q, want %q", err, want)
			}
		}},
		{"another 403 code is still a rejected key", http.StatusForbidden, `{"code":"legacy_key","message":"old key"}`, func(t *testing.T, err error) {
			if !strings.Contains(err.Error(), "API key rejected (status 403)") {
				t.Fatalf("err = %v, want the authError", err)
			}
		}},
		{"a 403 with no envelope is still a rejected key", http.StatusForbidden, `Forbidden`, func(t *testing.T, err error) {
			if !strings.Contains(err.Error(), "API key rejected (status 403)") {
				t.Fatalf("err = %v, want the authError", err)
			}
		}},
		{"read_only on a 401 is a rejected key", http.StatusUnauthorized, readOnlyBody, func(t *testing.T, err error) {
			if !strings.Contains(err.Error(), "API key rejected (status 401)") {
				t.Fatalf("err = %v, want the authError", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, n := respond(t, tt.status, tt.body)
			c := testClient(t, srv)
			_, _, err := c.Validate(context.Background(), oneComponent())
			if err == nil {
				t.Fatal("err = nil")
			}
			tt.check(t, err)
			if got := n.Load(); got != 1 {
				t.Errorf("requests = %d, want 1 (a refusal is an answer, not a blip)", got)
			}
		})
	}
}

// The same reading applies to the status poll.
func TestValidate_ForbiddenPollNamesTheRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"sbom_id":"s","scan_id":"x"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, forbiddenBody)
	}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv)
	_, _, err := c.Validate(context.Background(), oneComponent())
	var fb *ErrForbidden
	if !errors.As(err, &fb) {
		t.Fatalf("err = %T %v, want *ErrForbidden", err, err)
	}
}

// A service message is printed to a terminal, so control characters are
// collapsed before they reach one.
func TestRoleErrorsCollapseControlCharacters(t *testing.T) {
	for _, err := range []error{
		&ErrReadOnly{Message: "line one\n\x1b[31mforged"},
		&ErrForbidden{Message: "line one\n\x1b[31mforged"},
	} {
		if s := err.Error(); strings.ContainsAny(s, "\n\x1b") {
			t.Errorf("%T printed raw control characters: %q", err, s)
		}
	}
	if got := (&ErrForbidden{}).Error(); got != "your role in your Ossprey organisation doesn't allow this action; ask an admin of your team" {
		t.Errorf("empty forbidden = %q", got)
	}
}

// /malware/check: a read_only answer is every purl unavailable, with the
// service's message as the reason, so the pre-commit hook's own policy for an
// unchecked package decides; forbidden is an error.
func TestCheckMalware_RoleRefusals(t *testing.T) {
	purls := []string{"pkg:npm/left-pad@1.3.0", "pkg:pypi/requests@2.32.0"}

	srv, _ := respond(t, http.StatusForbidden, readOnlyBody)
	c := testClient(t, srv)
	res, err := c.CheckMalware(context.Background(), purls)
	if err != nil {
		t.Fatalf("read_only: err = %v, want an answer", err)
	}
	if len(res.Malicious) != 0 || len(res.Unavailable) != len(purls) {
		t.Fatalf("read_only: res = %+v, want every purl unavailable", res)
	}
	for i, u := range res.Unavailable {
		if u.Purl != purls[i] || !strings.HasPrefix(u.Reason, "Ossprey has no result for this package yet") {
			t.Errorf("unavailable[%d] = %+v", i, u)
		}
	}

	srv, _ = respond(t, http.StatusForbidden, forbiddenBody)
	c = testClient(t, srv)
	if _, err := c.CheckMalware(context.Background(), purls); !errors.As(err, new(*ErrForbidden)) {
		t.Fatalf("forbidden: err = %T %v, want *ErrForbidden", err, err)
	}
}

func TestRepoSBOM_ForbiddenNamesTheRole(t *testing.T) {
	srv, _ := respond(t, http.StatusForbidden, forbiddenBody)
	c := testClient(t, srv)
	if _, err := c.RepoSBOM(context.Background(), "pkg:github/o/r@main"); !errors.As(err, new(*ErrForbidden)) {
		t.Fatalf("err = %T %v, want *ErrForbidden", err, err)
	}
}

// A role that may not create keys gets the role error; any other refusal is
// still an *APIError, so init's 409 retry keeps working.
func TestCreateAPIKey_RoleRefusal(t *testing.T) {
	for _, tc := range []struct {
		body          string
		wantForbidden bool
	}{{forbiddenBody, true}, {`{"code":"key_limit","message":"Too many keys"}`, false}} {
		srv, _ := respond(t, http.StatusForbidden, tc.body)
		c := mustNewBearer(t, srv.URL, "jwt")
		_, err := c.CreateAPIKey(context.Background(), "ci-x", time.Now().Add(time.Hour))
		gotForbidden := errors.As(err, new(*ErrForbidden))
		var apiErr *APIError
		if gotForbidden != tc.wantForbidden || (!tc.wantForbidden && !errors.As(err, &apiErr)) {
			t.Errorf("body %s: err = %T %v", tc.body, err, err)
		}
	}
}
