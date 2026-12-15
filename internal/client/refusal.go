package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ossprey/ossprey-cli/internal/apitext"
	"github.com/ossprey/ossprey-cli/internal/monitor"
)

// Error codes the service puts in a refusal's body (orgs/errors.py
// OrgErrorCode, plus dashboard_access_denied for the Scan only role). They are
// a published contract: the service adds codes but never renames one.
const (
	CodeForbidden             = "forbidden"
	CodeDashboardAccessDenied = "dashboard_access_denied"
	CodeAccountRemoved        = "account_removed"
	CodeKeyLimit              = "key_limit"
)

// Refusal says why the service turned a request down, so a caller can tell a
// credential that needs renewing from one that is fine but not allowed.
type Refusal int

const (
	// RefusalNone: not an authorisation refusal (a 4xx about the request, a
	// 5xx, or no APIError at all).
	RefusalNone Refusal = iota
	// RefusalCredential: the credential is missing, expired or invalid. A
	// 401, or a 403 with no code, which is what API Gateway sends for an API
	// key it does not accept.
	RefusalCredential
	// RefusalRole: the credential is valid but the caller's role in the team
	// does not allow this (forbidden, dashboard_access_denied). Signing in
	// again changes nothing.
	RefusalRole
	// RefusalAccountRemoved: the team removed this person's access.
	RefusalAccountRemoved
	// RefusalKeyLimit: the team is at its API key limit.
	RefusalKeyLimit
	// RefusalOther: a coded 403 the CLI has no specific advice for
	// (legacy_key, membership_disabled...). The service's own message is the
	// whole of what is said.
	RefusalOther
)

func (r Refusal) String() string {
	switch r {
	case RefusalCredential:
		return "credential"
	case RefusalRole:
		return "role"
	case RefusalAccountRemoved:
		return "account removed"
	case RefusalKeyLimit:
		return "key limit"
	case RefusalOther:
		return "other"
	}
	return "none"
}

// APIError is a non-2xx response from the Ossprey API with the service's
// machine-readable code and user-facing message kept, so callers can branch
// on status and code (a 409 name conflict, a role refusal, a key limit) and
// print the service's reason rather than a guess.
type APIError struct {
	StatusCode int
	// Code is the service's error code, "" when the body carried none.
	Code string
	// Message is the service's message, made safe to print.
	Message string
	// credential names what the client sent ("login", "API key", "monitor
	// id"), so a refusal can say which one to fix or which one still works.
	credential string
}

// RefusalOf classifies err, looking through wrapping. Anything that is not an
// *APIError is RefusalNone.
func RefusalOf(err error) Refusal {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return RefusalNone
	}
	return apiErr.Refusal()
}

// Refusal classifies the error. account_removed wins whatever the status,
// since the service sends it as a 403 but signing in again never helps.
func (e *APIError) Refusal() Refusal {
	switch {
	case e.Code == CodeAccountRemoved:
		return RefusalAccountRemoved
	case e.StatusCode == http.StatusUnauthorized:
		return RefusalCredential
	case e.StatusCode != http.StatusForbidden:
		return RefusalNone
	case e.Code == "":
		return RefusalCredential
	case e.Code == CodeKeyLimit:
		return RefusalKeyLimit
	case e.Code == CodeForbidden || e.Code == CodeDashboardAccessDenied:
		return RefusalRole
	default:
		return RefusalOther
	}
}

func (e *APIError) Error() string {
	label := fmt.Sprintf("status %d", e.StatusCode)
	if e.Code != "" {
		label += ", " + e.Code
	}
	cred := e.credential
	if cred == "" {
		cred = "credential"
	}
	switch e.Refusal() {
	case RefusalCredential:
		if e.Code != "" && e.Message != "" {
			// A coded 401 is a sign-in the service will not serve (an SSO
			// rule, say); its own message says why better than we can.
			return fmt.Sprintf("%s refused (%s): %s", cred, label, sentence(e.Message))
		}
		return credentialRejected(cred, e.StatusCode)
	case RefusalRole:
		return fmt.Sprintf("request refused (%s): %s Your %s is still valid, so signing in again won't help. "+
			"If you need this, ask an admin of your team.",
			label, sentence(or(e.Message, "You do not have permission to do that.")), cred)
	case RefusalAccountRemoved:
		return fmt.Sprintf("access removed (%s): %s Signing in again won't help. "+
			"If you think this is a mistake, ask an admin of your team.",
			label, sentence(or(e.Message, "Your organisation has removed your access to Ossprey.")))
	case RefusalOther:
		return fmt.Sprintf("request refused (%s): %s", label, sentence(or(e.Message, "Ossprey refused this request.")))
	case RefusalKeyLimit:
		return fmt.Sprintf("API key limit reached (%s): %s An admin of your team must free a key or raise the team's key limit "+
			"before another can be created. `ossprey keys list` shows your own keys, and `ossprey keys revoke <id or name>` frees one of them.",
			label, sentence(or(e.Message, "This organisation has reached its API key limit.")))
	}
	return fmt.Sprintf("API error (status %d): %s", e.StatusCode, e.Message)
}

// credentialRejected is the message for a credential the service did not
// accept, naming where it came from (see submit.NewClient).
func credentialRejected(cred string, status int) string {
	switch cred {
	case "monitor id":
		return fmt.Sprintf("monitor id rejected (status %d): check the id passed to --monitor", status)
	case "login":
		return fmt.Sprintf("login rejected (status %d): your session is no longer valid, run `ossprey login` to sign in again", status)
	case "API key":
		return fmt.Sprintf("API key rejected (status %d): check OSSPREY_API_KEY (or --api-key), or run `ossprey login`", status)
	}
	return fmt.Sprintf("credential rejected (status %d)", status)
}

// credential names the credential this client sends.
func (c *Client) credential() string {
	switch {
	case c.IngestToken != "":
		return "monitor id"
	case c.BearerToken != "":
		return "login"
	default:
		return "API key"
	}
}

// apiError decodes a non-2xx response into an *APIError for this client's
// credential.
func (c *Client) apiError(status int, body []byte) *APIError {
	code, msg := decodeErrorBody(body, c.scrub)
	return &APIError{StatusCode: status, Code: code, Message: msg, credential: c.credential()}
}

// scrub removes the credential this client sent from text the service sent
// back, so a message that echoes the request (a monitor id in the path, an
// API key or bearer token in a header) never prints it. It runs before any
// normalising or cutting to length, so a credential that crosses the cut is
// never left mostly readable.
func (c *Client) scrub(s string) string {
	if c.IngestToken != "" {
		s = strings.ReplaceAll(s, c.IngestToken, monitor.Redact(c.IngestToken))
	}
	// Both as configured and as sent: HTTP trims the header value, so an
	// echo carries the trimmed form.
	for _, secret := range []string{c.APIKey, strings.TrimSpace(c.APIKey), c.BearerToken, strings.TrimSpace(c.BearerToken)} {
		// A very short value would redact ordinary words; real credentials
		// are far longer.
		if len(secret) >= 8 {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

// bodyText is a response body made safe to print in an error: scrubbed,
// decoded from the error envelope where there is one, on one line.
func (c *Client) bodyText(body []byte) string {
	code, msg := decodeErrorBody(body, c.scrub)
	if code != "" {
		return code + ": " + msg
	}
	return msg
}

// apiText is one API-supplied string made safe to print.
func (c *Client) apiText(s string) string {
	return truncate(apitext.OneLine(c.scrub(s)), 300)
}

// authError turns a 401/403 into something a user can act on. The raw body is
// a JSON envelope, so it is decoded rather than printed: its code tells an
// expired credential from a role refusal, and its message says why.
func (c *Client) authError(status int, body []byte) error {
	return c.apiError(status, body)
}

// decodeErrorBody reads the service's error envelope
// ({"status":"FAILED","error":...,"message":...,"code":...}), falling back to
// the raw body for the message. Both come back safe to print.
func decodeErrorBody(body []byte, scrub func(string) string) (code, msg string) {
	var envelope struct {
		Message string `json:"message"`
		Error   string `json:"error"`
		Code    string `json:"code"`
		// The detail behind a generic message: a failed scan answers
		// "Failed to process job" with the reason here.
		Detail string `json:"error_message"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", truncate(apitext.OneLine(scrub(string(body))), 300)
	}
	code = truncate(apitext.OneLine(scrub(envelope.Code)), 64)
	msg = or(envelope.Message, envelope.Error)
	if envelope.Detail != "" && envelope.Detail != msg {
		msg = strings.TrimSpace(strings.TrimSuffix(msg, ".") + ": " + envelope.Detail)
	}
	if msg == "" && code == "" {
		msg = string(body)
	}
	return code, truncate(apitext.OneLine(scrub(msg)), 300)
}

// apiErrorMessage extracts the user-facing message from an API error envelope,
// falling back to the raw body, safe to print.
func apiErrorMessage(body []byte) string {
	_, msg := decodeErrorBody(body, func(s string) string { return s })
	return msg
}

func or(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}

// sentence ends s with a full stop when it has no closing punctuation, so the
// advice that follows reads as its own sentence.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s[len(s)-1:], ".!?") {
		return s
	}
	return s + "."
}
