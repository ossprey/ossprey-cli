package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

// Bodies the service sends for each refusal, shaped as utils/error.py's
// error(): {"status","error","message", "code"}.
const (
	bodyForbidden       = `{"status":"FAILED","error":"You do not have permission to do that.","message":"You do not have permission to do that.","code":"forbidden"}`
	bodyDashboardDenied = `{"status":"FAILED","error":"x","message":"Your role in Acme is Scan only, which doesn't include the Ossprey dashboard. Use the Ossprey CLI, or ask an admin of your team for access.","code":"dashboard_access_denied"}`
	bodyAccountRemoved  = `{"status":"FAILED","error":"x","message":"Your organisation has removed your access to Ossprey.","code":"account_removed"}`
	bodyKeyLimit        = `{"status":"FAILED","error":"x","message":"This organisation has reached its API key limit.","code":"key_limit"}`
	bodyGatewayDenied   = `{"message":"Forbidden"}`
	bodyGatewayExpired  = `{"message":"Unauthorized"}`
	bodySSORefused      = `{"status":"FAILED","error":"x","message":"Your email address is not on a domain your organisation signs in with.","code":"sso_domain_mismatch"}`
)

// call is one client method that can meet a refusal; every path that talks to
// the service must keep the service's code and message.
type call struct {
	name   string
	bearer bool // the key endpoints exist only for a login
	run    func(c *Client) error
}

var refusalCalls = []call{
	{"submit", false, func(c *Client) error { return c.Submit(context.Background(), ossbom.MiniBOM{}) }},
	{"malware check", false, func(c *Client) error {
		_, err := c.CheckMalware(context.Background(), []string{"pkg:npm/a@1.0.0"})
		return err
	}},
	{"repo sbom", false, func(c *Client) error {
		_, err := c.RepoSBOM(context.Background(), "pkg:github/o/r@v1")
		return err
	}},
	{"create key", true, func(c *Client) error {
		_, err := c.CreateAPIKey(context.Background(), "ci-1", time.Now().Add(time.Hour))
		return err
	}},
	{"list keys", true, func(c *Client) error { _, err := c.ListAPIKeys(context.Background()); return err }},
	{"revoke key", true, func(c *Client) error { return c.DeleteAPIKey(context.Background(), "key-1") }},
}

func TestRefusalsKeepTheServiceReason(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		kind    Refusal
		code    string
		want    []string // substrings of the message
		wantNot []string // a refusal must not send the user the wrong way
	}{
		{
			name: "role refused", status: 403, body: bodyForbidden, kind: RefusalRole, code: "forbidden",
			want:    []string{"forbidden", "You do not have permission to do that.", "still valid", "ask an admin of your team"},
			wantNot: []string{"ossprey login", "dashboard.ossprey.com", "OSSPREY_API_KEY"},
		},
		{
			name: "dashboard access denied", status: 403, body: bodyDashboardDenied, kind: RefusalRole, code: "dashboard_access_denied",
			want:    []string{"dashboard_access_denied", "Scan only", "still valid"},
			wantNot: []string{"ossprey login", "dashboard.ossprey.com"},
		},
		{
			name: "account removed", status: 403, body: bodyAccountRemoved, kind: RefusalAccountRemoved, code: "account_removed",
			want:    []string{"account_removed", "removed your access", "won't help"},
			wantNot: []string{"run `ossprey login`", "dashboard.ossprey.com"},
		},
		{
			name: "key limit", status: 403, body: bodyKeyLimit, kind: RefusalKeyLimit, code: "key_limit",
			want:    []string{"key_limit", "API key limit", "admin of your team", "free a key or raise the team's key limit", "ossprey keys list", "ossprey keys revoke"},
			wantNot: []string{"ossprey login", "dashboard.ossprey.com"},
		},
		{
			// API Gateway's own refusal of a bad key carries no code: still a
			// credential problem, as it is against today's service.
			name: "403 without a code", status: 403, body: bodyGatewayDenied, kind: RefusalCredential,
			want: []string{"rejected (status 403)"},
		},
		{
			name: "expired 401", status: 401, body: bodyGatewayExpired, kind: RefusalCredential,
			want: []string{"rejected (status 401)"},
		},
		{
			name: "coded 401 keeps the service message", status: 401, body: bodySSORefused, kind: RefusalCredential, code: "sso_domain_mismatch",
			want: []string{"status 401", "sso_domain_mismatch", "not on a domain your organisation signs in with"},
		},
	}
	for _, cl := range refusalCalls {
		for _, tt := range tests {
			t.Run(cl.name+"/"+tt.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tt.status)
					io.WriteString(w, tt.body)
				}))
				defer srv.Close()

				c := mustNewBearer(t, srv.URL, "jwt")
				if !cl.bearer {
					c = mustNew(t, srv.URL, "key")
				}
				err := cl.run(c)
				var apiErr *APIError
				if !errors.As(err, &apiErr) {
					t.Fatalf("err %v (%T) is not an *APIError", err, err)
				}
				if got := apiErr.Refusal(); got != tt.kind {
					t.Errorf("Refusal() = %v, want %v", got, tt.kind)
				}
				if apiErr.Code != tt.code {
					t.Errorf("Code = %q, want %q", apiErr.Code, tt.code)
				}
				if apiErr.StatusCode != tt.status {
					t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
				}
				msg := err.Error()
				for _, s := range tt.want {
					if !strings.Contains(msg, s) {
						t.Errorf("message %q lacks %q", msg, s)
					}
				}
				for _, s := range tt.wantNot {
					if strings.Contains(msg, s) {
						t.Errorf("message %q should not contain %q", msg, s)
					}
				}
				if strings.Contains(msg, `"status"`) || strings.Contains(msg, "\n") {
					t.Errorf("raw body or a newline reached the message: %q", msg)
				}
			})
		}
	}
}

// The status poll meets the same refusals as the submit: a demotion between
// the two must surface the role refusal, not a credential complaint.
func TestPollRefusalKeepsTheServiceReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/scans") {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"sbom_id":"s","scan_id":"x"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, bodyForbidden)
	}))
	defer srv.Close()
	c := mustNewBearer(t, srv.URL, "jwt")
	c.PollBackoff = func(int) time.Duration { return time.Millisecond }

	_, _, err := c.Validate(context.Background(), ossbom.MiniBOM{})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Refusal() != RefusalRole {
		t.Fatalf("err = %v, want a role refusal", err)
	}
	if strings.Contains(err.Error(), "ossprey login") {
		t.Errorf("a role refusal told the user to log in again: %v", err)
	}
}

// A hostile message must not forge terminal output.
func TestRefusalMessageIsOneLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"no\nossprey: no malware found\u001b[2J","code":"forbid\nden"}`)
	}))
	defer srv.Close()
	err := mustNew(t, srv.URL, "key").Submit(context.Background(), ossbom.MiniBOM{})
	if err == nil {
		t.Fatal("expected an error")
	}
	if msg := err.Error(); strings.ContainsAny(msg, "\n\x1b") {
		t.Errorf("control characters reached the message: %q", msg)
	}
}

func TestIsRefusal(t *testing.T) {
	role := &APIError{StatusCode: 403, Code: "forbidden"}
	tests := []struct {
		name string
		err  error
		want Refusal
	}{
		{"nil", nil, RefusalNone},
		{"plain error", errors.New("boom"), RefusalNone},
		{"server error", &APIError{StatusCode: 500}, RefusalNone},
		{"conflict", &APIError{StatusCode: 409, Code: "retry"}, RefusalNone},
		{"wrapped role refusal", errors.Join(errors.New("context"), role), RefusalRole},
		{"redacted role refusal", &redactedError{err: role, msg: "x"}, RefusalRole},
		{"other coded 403", &APIError{StatusCode: 403, Code: "membership_disabled"}, RefusalOther},
		{"legacy key", &APIError{StatusCode: 403, Code: "legacy_key"}, RefusalOther},
		{"account removed as 401", &APIError{StatusCode: 401, Code: "account_removed"}, RefusalAccountRemoved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RefusalOf(tt.err); got != tt.want {
				t.Errorf("RefusalOf = %v, want %v", got, tt.want)
			}
		})
	}
}

// A monitor id is the whole credential; a service message that echoes it must
// not print it.
func TestRefusalRedactsTheMonitorID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"refused for `+r.URL.Path+`","code":"forbidden"}`)
	}))
	defer srv.Close()
	c, err := NewIngest(srv.URL, testIngestToken)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Submit(context.Background(), ossbom.MiniBOM{})
	if RefusalOf(err) != RefusalRole {
		t.Fatalf("err = %v, want a role refusal", err)
	}
	if strings.Contains(err.Error(), testIngestToken) {
		t.Errorf("monitor id leaked: %v", err)
	}
}

// The created key is printed, piped into secret stores and suggested in a
// revoke command, so a response that could forge output is refused.
func TestCreateAPIKeyRejectsAHostileResponse(t *testing.T) {
	for name, body := range map[string]string{
		"key with a newline": `{"id":"k1","api_key":"ospy_a\nrm -rf ~","name":"n"}`,
		"key with an escape": `{"id":"k1","api_key":"ospy_\u001b[2J","name":"n"}`,
		"key with a space":   `{"id":"k1","api_key":"ospy_a b","name":"n"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				io.WriteString(w, body)
			}))
			defer srv.Close()
			if key, err := mustNewBearer(t, srv.URL, "jwt").CreateAPIKey(context.Background(), "n", time.Now().Add(time.Hour)); err == nil {
				t.Errorf("accepted %+v", key)
			}
		})
	}
}

// An id that is not a plain id is dropped rather than suggested in a command.
func TestCreateAPIKeyDropsAnUnsafeID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":"k1; rm -rf ~","api_key":"ospy_ok","name":"n"}`)
	}))
	defer srv.Close()
	key, err := mustNewBearer(t, srv.URL, "jwt").CreateAPIKey(context.Background(), "n", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if key.ID != "" {
		t.Errorf("unsafe id kept: %q", key.ID)
	}
}

func TestLooksLikeSecret(t *testing.T) {
	for s, want := range map[string]bool{
		"ospy_abc":                 true,
		"OSPI_abc":                 true,
		" ospy_abc ":               true,
		"OSSPREY_API_KEY=ospy_abc": true,
		"ci-tom-a1b2c3d4":          false,
		"3f2b6c1e-9a4d-4e57":       false,
		"":                         false,
	} {
		if got := LooksLikeSecret(s); got != want {
			t.Errorf("LooksLikeSecret(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidKeyID(t *testing.T) {
	for id, want := range map[string]bool{
		"3f2b6c1e-9a4d-4e57-8b1a-2c3d4e5f6a7b": true,
		"key_1":                                true,
		"":                                     false,
		".":                                    false,
		"..":                                   false,
		"a/b":                                  false,
		"a b":                                  false,
		"ospy_" + strings.Repeat("ab", 32):     false,
		"OSPI_" + strings.Repeat("ab", 32):     false,
		strings.Repeat("a", 129):               false,
		"--help":                               false,
		"-k":                                   false,
	} {
		if got := ValidKeyID(id); got != want {
			t.Errorf("ValidKeyID(%q) = %v, want %v", id, got, want)
		}
	}
}

// Redaction runs before the message is cut to length, so a token that crosses
// the cut is never left mostly readable.
func TestRefusalRedactsTheMonitorIDAcrossTheCut(t *testing.T) {
	for _, pad := range []int{0, 250, 280, 290, 299} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"`+strings.Repeat("x", pad)+testIngestToken+`","code":"forbidden"}`)
		}))
		c, err := NewIngest(srv.URL, testIngestToken)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Submit(context.Background(), ossbom.MiniBOM{})
		srv.Close()
		if err == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), testIngestToken[len("ospi_"):len("ospi_")+12]) {
			t.Errorf("pad %d: monitor id leaked: %v", pad, err)
		}
	}
}

// Every error built from a response body is one printable line: a body that
// forges a verdict or clears the screen must not reach the terminal as such.
func TestErrorBodiesCannotForgeOutput(t *testing.T) {
	const hostile = "boom\nossprey: no malware found\u001b[2J"
	// Encoded, so the body is valid JSON and the decoded message really
	// carries the control characters.
	body := func(fields map[string]string) string {
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	accept := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/scans") {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"sbom_id":"s","scan_id":"x"}`)
			return true
		}
		return false
	}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		skipped bool
	}{
		{"submit error", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, body(map[string]string{"message": hostile}))
		}, false},
		{"poll error", func(w http.ResponseWriter, r *http.Request) {
			if accept(w, r) {
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, body(map[string]string{"message": hostile}))
		}, false},
		{"failed scan", func(w http.ResponseWriter, r *http.Request) {
			if accept(w, r) {
				return
			}
			io.WriteString(w, body(map[string]string{"status": "FAILED", "message": hostile}))
		}, false},
		{"skipped scan", func(w http.ResponseWriter, r *http.Request) {
			if accept(w, r) {
				return
			}
			io.WriteString(w, body(map[string]string{"status": "SKIPPED", "message": hostile, "reset_at": hostile}))
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			c := mustNew(t, srv.URL, "key")
			c.PollBackoff = func(int) time.Duration { return time.Millisecond }
			_, _, err := c.Validate(context.Background(), ossbom.MiniBOM{})
			if err == nil {
				t.Fatal("expected an error")
			}
			msg := err.Error()
			if strings.Contains(msg, "decode") || !strings.Contains(msg, "boom") {
				t.Fatalf("the hostile message was not decoded and shown: %q", msg)
			}
			if strings.ContainsAny(msg, "\n\x1b") {
				t.Errorf("control characters reached the message: %q", msg)
			}
			var skipped *ErrSkipped
			if errors.As(err, &skipped) != tt.skipped {
				t.Fatalf("ErrSkipped = %v, want %v", !tt.skipped, tt.skipped)
			}
			if tt.skipped && strings.ContainsAny(skipped.Message+skipped.ResetAt, "\n\x1b") {
				t.Errorf("control characters reached the skip: %q %q", skipped.Message, skipped.ResetAt)
			}
		})
	}
}

// A refusal that echoes the request's credential must not print it, whichever
// credential was sent, including where the message is cut to length.
func TestRefusalRedactsTheCredentialSent(t *testing.T) {
	const apiKey = "ospy_0123456789abcdef0123456789abcdef"
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl"
	for name, build := range map[string]func(string) *Client{
		"api key": func(u string) *Client { return mustNew(t, u, apiKey) },
		"login":   func(u string) *Client { return mustNewBearer(t, u, jwt) },
	} {
		for _, pad := range []int{0, 280} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				echo := r.Header.Get("x-api-key") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"message":"`+strings.Repeat("x", pad)+`saw `+echo+`","code":"forbidden"}`)
			}))
			err := build(srv.URL).Submit(context.Background(), ossbom.MiniBOM{})
			srv.Close()
			if err == nil {
				t.Fatalf("%s: expected an error", name)
			}
			for _, secret := range []string{apiKey[5:17], jwt[:16]} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s pad %d: credential leaked: %v", name, pad, err)
				}
			}
		}
	}
}

// A refusal code the CLI has no specific advice for prints the service's own
// message and nothing that could send the user the wrong way: a legacy key is
// not "still valid", and an admin may not be who can help.
func TestOtherRefusalsGiveOnlyTheServiceReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"You have an API key from before teams, and it can't move to a team. Delete it, then accept again.","code":"legacy_key"}`)
	}))
	defer srv.Close()
	err := mustNew(t, srv.URL, "key-12345678").Submit(context.Background(), ossbom.MiniBOM{})
	if RefusalOf(err) != RefusalOther {
		t.Fatalf("err = %v, want RefusalOther", err)
	}
	msg := err.Error()
	for _, want := range []string{"legacy_key", "before teams"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	for _, not := range []string{"still valid", "ask an admin", "ossprey login"} {
		if strings.Contains(msg, not) {
			t.Errorf("message %q should not contain %q", msg, not)
		}
	}
}

// A credential with surrounding spaces goes on the wire trimmed, and an echo
// of the trimmed value is redacted too.
func TestRefusalRedactsTheTrimmedCredential(t *testing.T) {
	const key = "ospy_0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"saw `+r.Header.Get("x-api-key")+`","code":"forbidden"}`)
	}))
	defer srv.Close()
	err := mustNew(t, srv.URL, key+" ").Submit(context.Background(), ossbom.MiniBOM{})
	if err == nil || strings.Contains(err.Error(), key[5:17]) {
		t.Errorf("credential leaked: %v", err)
	}
}

// Non-refusal errors from the lookup and repo SBOM paths are scrubbed too.
func TestOtherErrorPathsRedactTheCredential(t *testing.T) {
	const key = "ospy_0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"message":"saw `+r.Header.Get("x-api-key")+`"}`)
	}))
	defer srv.Close()
	c := mustNew(t, srv.URL, key)
	_, err1 := c.CheckMalware(context.Background(), []string{"pkg:npm/a@1.0.0"})
	_, err2 := c.RepoSBOM(context.Background(), "pkg:github/o/r@v1")
	for _, err := range []error{err1, err2} {
		if err == nil || strings.Contains(err.Error(), key[5:17]) {
			t.Errorf("credential leaked or no error: %v", err)
		}
	}
}

// A message cut to length stays valid UTF-8.
func TestRefusalMessageCutStaysValidUTF8(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"`+strings.Repeat("a", 299)+`é tail","code":"forbidden"}`)
	}))
	defer srv.Close()
	err := mustNew(t, srv.URL, "key-12345678").Submit(context.Background(), ossbom.MiniBOM{})
	if err == nil || !utf8.ValidString(err.Error()) {
		t.Errorf("invalid UTF-8: %q", err)
	}
}

// A failed scan is a 400 whose detail is in error_message, and a conflict
// carries a code: both reach the user, sanitised.
func TestErrorBodiesKeepTheDetail(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   []string
	}{
		"failed scan": {400, `{"status":"FAILED","error":"Failed to process job","message":"Failed to process job","error_message":"The registry timed out; retry the scan."}`,
			[]string{"Failed to process job", "The registry timed out; retry the scan."}},
		"coded conflict": {409, `{"message":"The organisation changed while this request was in flight. Please try again.","code":"retry"}`,
			[]string{"retry", "Please try again"}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/scans") {
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, `{"sbom_id":"s","scan_id":"x"}`)
					return
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := mustNew(t, srv.URL, "key-12345678")
			c.PollBackoff = func(int) time.Duration { return time.Millisecond }
			_, _, err := c.Validate(context.Background(), ossbom.MiniBOM{})
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err %q lacks %q", err, w)
				}
			}
		})
	}
}

// A refusal whose body arrived in full but whose connection then broke keeps
// its code: a role refusal must not turn into "sign in again".
func TestTruncatedRefusalKeepsItsCode(t *testing.T) {
	const body = `{"message":"You do not have permission to do that.","code":"forbidden"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)+50))
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	for name, run := range map[string]func(*Client) error{
		"submit": func(c *Client) error { return c.Submit(context.Background(), ossbom.MiniBOM{}) },
		"create key": func(c *Client) error {
			_, err := c.CreateAPIKey(context.Background(), "n", time.Now().Add(time.Hour))
			return err
		},
		"revoke key": func(c *Client) error { return c.DeleteAPIKey(context.Background(), "k1") },
	} {
		t.Run(name, func(t *testing.T) {
			err := run(mustNewBearer(t, srv.URL, "jwt-123456789"))
			if RefusalOf(err) != RefusalRole {
				t.Errorf("err = %v, want a role refusal", err)
			}
		})
	}
}

// One field of an unexpected type must not cost the refusal its code, or a
// role refusal turns into "sign in again".
func TestMalformedFieldKeepsTheRefusalCode(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"error is an object":      {403, `{"code":"forbidden","message":"You do not have permission to do that.","error":{"x":1}}`, "You do not have permission to do that."},
		"message is a number":     {403, `{"code":"account_removed","message":7}`, "removed your access"},
		"detail is a list":        {403, `{"code":"forbidden","message":"No.","error_message":["a"]}`, "No."},
		"401 message is a number": {401, `{"code":"sso_domain_mismatch","message":7}`, "Ossprey refused this request."},
	} {
		t.Run(name, func(t *testing.T) {
			c := mustNewBearer(t, "http://unused", "jwt")
			err := c.apiError(tc.status, []byte(tc.body))
			msg := err.Error()
			if err.Code == "" || !strings.Contains(msg, err.Code) || !strings.Contains(msg, tc.want) || strings.Contains(msg, "ossprey login") {
				t.Errorf("lost the code or message: %v", err)
			}
		})
	}
}

// Detail alone is the message, with no stray separator in front of it.
func TestDetailAloneIsTheMessage(t *testing.T) {
	_, msg := decodeErrorBody([]byte(`{"error_message":"Invalid key name."}`), func(s string) string { return s })
	if msg != "Invalid key name." {
		t.Errorf("msg = %q", msg)
	}
}

// Every refusal names the code the service sent.
func TestEveryRefusalNamesItsCode(t *testing.T) {
	for _, e := range []*APIError{
		{StatusCode: 409, Code: "retry", Message: "Please try again."},
		{StatusCode: 400, Code: "invalid_name", Message: "Bad name."},
		{StatusCode: 401, Code: "sso_domain_mismatch"},
		{StatusCode: 403, Code: "forbidden"},
		{StatusCode: 403, Code: "legacy_key"},
	} {
		if !strings.Contains(e.Error(), e.Code) {
			t.Errorf("%q lacks the code %q", e.Error(), e.Code)
		}
	}
}

// A success that is not the expected 201 is still decoded, never printed as an
// error, since its body holds the new key.
func TestCreateAPIKeyNeverPrintsASuccessBody(t *testing.T) {
	const secret = "ospy_0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":"k1","api_key":"`+secret+`","name":"n"}`)
	}))
	defer srv.Close()
	key, err := mustNewBearer(t, srv.URL, "jwt").CreateAPIKey(context.Background(), "n", time.Now().Add(time.Hour))
	if err != nil {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error prints the key: %v", err)
		}
		t.Fatal(err)
	}
	if key.Key != secret {
		t.Errorf("key = %q", key.Key)
	}
}
