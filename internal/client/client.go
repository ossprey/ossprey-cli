package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ossprey/ossprey-cli/internal/apitext"
	"github.com/ossprey/ossprey-cli/internal/monitor"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

const pollInterval = 3 * time.Second

// 300 polls at pollInterval gives a ~15 minute default ceiling, above the
// platform's 850s budget. OSSPREY_VERDICT_TIMEOUT overrides it.
const maxPollAttempts = 300

// retryInterval is the wait before the first submit retry; the second waits
// twice as long. Kept short deliberately: this covers a dropped connection or a
// load balancer blipping, not an outage, and a scan sits in front of a
// developer's install.
const retryInterval = 500 * time.Millisecond

// maxSubmitAttempts is one submit plus two retries. A blip usually clears on
// the first retry, and more attempts would trade a rare save against seconds
// added to every genuinely-down run.
const maxSubmitAttempts = 3

// maxTransientPolls is how many consecutive transient status-poll failures are
// tolerated before the scan is given up on. Bounded rather than unlimited: an
// API that is simply down would otherwise hold the caller for the full poll
// ceiling with nothing to show.
const maxTransientPolls = 3

// defaultBaseURL is used when New is called without an explicit URL.
const defaultBaseURL = "https://api.ossprey.com"

// Client-identity headers. The API turns these into a metric dimension, which is
// how a customer's version becomes visible without asking them for it.
const (
	clientHeader      = "X-Ossprey-Client"
	clientVersionHdr  = "X-Ossprey-Client-Version"
	defaultClientName = "cli"
	clientNameEnv     = "OSSPREY_CLIENT"
)

// clientNamePattern bounds what a wrapper may call itself: the value becomes a
// metric dimension, so it is held to the same shape the API accepts.
var clientNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// Version is this binary's release version, set from main at startup (the same
// ldflag-injected value `ossprey --version` prints). Wrappers report their own
// identity through OSSPREY_CLIENT instead of replacing this: the version of the
// CLI actually doing the scanning is what support needs.
var Version = "0.0.0-dev"

// clientName is what invoked us: the GitHub Action or Azure DevOps task wrapping
// this binary when one did, otherwise the CLI itself. An unusable value falls
// back to "cli" rather than sending junk the API would have to reject.
func clientName() string {
	name := strings.ToLower(strings.TrimSpace(os.Getenv(clientNameEnv)))
	if !clientNamePattern.MatchString(name) {
		return defaultClientName
	}
	return name
}

// APIKeyFromEnv returns the first non-empty value of OSSPREY_API_KEY then
// API_KEY. Returns "" if neither is set.
func APIKeyFromEnv() string {
	for _, v := range []string{"OSSPREY_API_KEY", "API_KEY"} {
		if k := os.Getenv(v); k != "" {
			return k
		}
	}
	return ""
}

// Client speaks to the Ossprey scans API. Mirrors ossprey/ossprey.py from v1.
// Exactly one credential field is set, and it picks both the route mount and the
// auth header:
//
//	APIKey      -> /public/v1     , x-api-key
//	BearerToken -> /dashboard/v1  , Authorization: Bearer  (from `ossprey login`)
//	IngestToken -> /ingest/<token>, no header at all
//
// All three are served by the same backend. The ingest mount is submit-only: it
// has no status endpoint, so Validate refuses an ingest client rather than
// polling a route that does not exist.
type Client struct {
	BaseURL     string
	APIKey      string
	BearerToken string
	IngestToken string
	HTTP        *http.Client

	// PollBackoff returns the wait before poll `attempt`. Overridden in tests.
	PollBackoff func(attempt int) time.Duration

	// RetryBackoff returns the wait before submit retry `attempt`. Overridden
	// in tests, for the same reason PollBackoff is: nothing in the suite should
	// spend real seconds asleep.
	RetryBackoff func(attempt int) time.Duration

	// VerdictTimeout caps how long Validate polls for a verdict.
	VerdictTimeout time.Duration
}

// New constructs an API-key Client; baseURL defaults to https://api.ossprey.com.
func New(baseURL, apiKey string) (*Client, error) {
	if apiKey == "" {
		return nil, errors.New("API key is required")
	}
	c := newClient(baseURL)
	c.APIKey = apiKey
	return c, nil
}

// NewBearer constructs a Client authenticating with an Auth0 access token.
func NewBearer(baseURL, token string) (*Client, error) {
	if token == "" {
		return nil, errors.New("access token is required")
	}
	c := newClient(baseURL)
	c.BearerToken = token
	return c, nil
}

// NewIngest constructs a submit-only Client for a monitor's ingest token.
//
// The token is validated here rather than at the call site because it lands in
// a URL path: a value carrying a slash or a query character would silently
// retarget the request at a different route.
func NewIngest(baseURL, token string) (*Client, error) {
	if !monitor.ValidToken(token) {
		return nil, fmt.Errorf("invalid monitor id: expected %s followed by 64 hex characters", monitor.Prefix)
	}
	c := newClient(baseURL)
	c.IngestToken = token
	return c, nil
}

func newClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Client{
		BaseURL:        baseURL,
		HTTP:           &http.Client{Timeout: 60 * time.Second},
		PollBackoff:    defaultPollBackoff,
		RetryBackoff:   defaultRetryBackoff,
		VerdictTimeout: verdictTimeoutFromEnv(),
	}
}

// mount returns the API route prefix matching the auth method.
func (c *Client) mount() string {
	switch {
	case c.IngestToken != "":
		return "/ingest/" + c.IngestToken
	case c.BearerToken != "":
		return "/dashboard/v1"
	default:
		return "/public/v1"
	}
}

// authenticate sets the auth header matching the client's credential.
//
// An ingest client sends none: its credential is the path. Returning early
// matters -- falling through would send an empty x-api-key header, which reads
// as a malformed API key rather than as no credential at all.
func (c *Client) authenticate(req *http.Request) {
	switch {
	case c.IngestToken != "":
		return
	case c.BearerToken != "":
		req.Header.Set("Authorization", "Bearer "+c.BearerToken)
	default:
		req.Header.Set("x-api-key", c.APIKey)
	}
}

func defaultPollBackoff(int) time.Duration {
	return pollInterval
}

func defaultRetryBackoff(attempt int) time.Duration {
	return time.Duration(attempt) * retryInterval
}

// retryable reports whether an HTTP status is worth sending the request again.
//
// Only the gateway family qualifies. A 4xx is a real answer -- a bad key, a
// malformed SBOM -- and repeating it just delays the same failure; a 500 is the
// backend having already accepted and processed the request, so a retry risks a
// duplicate scan against the user's quota for no better odds.
func retryable(status int) bool {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// sleepOrDone waits for d unless ctx ends first, in which case it returns the
// context's error. Retries must never outlive a cancelled scan: a plain
// time.Sleep here would keep a Ctrl-C'd or timed-out run alive for the backoff.
func sleepOrDone(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// authError turns a 401/403 into something a user can act on. The raw body is
// a JSON blob naming no fix, and the credential could have come from any of
// three places (see submit.NewClient), so the message names all of them.
func (c *Client) authError(status int) error {
	switch {
	case c.IngestToken != "":
		return fmt.Errorf("monitor id rejected (status %d): check the id passed to --monitor", status)
	case c.BearerToken != "":
		return fmt.Errorf("login rejected (status %d): your session is no longer valid, run `ossprey login` to sign in again", status)
	default:
		return fmt.Errorf("API key rejected (status %d): check OSSPREY_API_KEY (or --api-key), or run `ossprey login`", status)
	}
}

// The org error codes a 403 can carry that the CLI words differently from a
// rejected credential (service `orgs/errors.py`, a published contract).
const (
	codeReadOnly  = "read_only"
	codeForbidden = "forbidden"
)

// ErrReadOnly is a read-only member asking for a package Ossprey holds no
// result for: the service refused to start a scan and started nothing. Not a
// credential problem, and not a failed scan: the packages simply have no
// verdict, so callers treat them as they treat any package nobody checked.
type ErrReadOnly struct {
	// Message is the service's own explanation, or ossbom.ReadOnlyMessage
	// when it sent none. Untrusted for display; run it through apitext.
	Message string
}

func (e *ErrReadOnly) Error() string { return apitext.OneLine(e.Message) }

// ErrForbidden is the caller's role in their organisation not allowing the
// request (403 `forbidden`). The credential is fine, so the authError advice
// to sign in again would send the user round in a circle.
type ErrForbidden struct {
	Message string
}

func (e *ErrForbidden) Error() string {
	const s = "your role in your Ossprey organisation doesn't allow this action"
	if msg := apitext.OneLine(e.Message); msg != "" {
		return s + ": " + truncate(msg, 300)
	}
	return s + "; ask an admin of your team"
}

// refusal turns a 401/403 into an error. A 403 whose body names the
// `read_only` or `forbidden` org code is about the caller's role, not their
// credential, so it gets its own error; everything else stays an authError.
func (c *Client) refusal(status int, body []byte) error {
	if status == http.StatusForbidden {
		switch code, msg := apiErrorCode(body); code {
		case codeReadOnly:
			if strings.TrimSpace(msg) == "" {
				msg = ossbom.ReadOnlyMessage
			}
			return &ErrReadOnly{Message: msg}
		case codeForbidden:
			return &ErrForbidden{Message: msg}
		}
	}
	return c.authError(status)
}

type submitResponse struct {
	SBOMID string `json:"sbom_id"`
	ScanID string `json:"scan_id"`
}

// skipMessage explains a skip from output; Rust is the only ecosystem it names.
func skipMessage(output json.RawMessage) string {
	const quota = "Quota exhausted"
	var o struct {
		Reason            string    `json:"reason"`
		SkippedEcosystems []*string `json:"skipped_ecosystems"`
	}
	// A field of the wrong type still leaves the reason decoded.
	var te *json.UnmarshalTypeError
	err := json.Unmarshal(output, &o)
	if err != nil && !errors.As(err, &te) {
		return quota
	}
	// A list that failed part way, or holds a null, is not trusted.
	if err != nil || slices.Contains(o.SkippedEcosystems, nil) {
		o.SkippedEcosystems = nil
	}
	if o.Reason == "no_scannable_components" {
		if slices.ContainsFunc(o.SkippedEcosystems, func(e *string) bool { return *e == "cargo" }) {
			return "Rust (crates.io) scanning is available on Teams and Enterprise plans"
		}
		return "Nothing in this project is in an ecosystem Ossprey scans"
	}
	return quota
}

type statusResponse struct {
	Status  string          `json:"status"`
	Output  json.RawMessage `json:"output"`
	Message string          `json:"message"`
	ResetAt string          `json:"reset_at"`
	// The floor this scan was graded at. Beside the SBOM rather than inside it:
	// it is a property of the scan, not of the document, and the document is an
	// SBOM that other formats have to be able to carry.
	FailingSeverityFloor string `json:"failing_severity_floor"`
}

// ErrIngestSubmitOnly is returned when a verdict is asked of a monitor id.
// A monitor submits scans and reads nothing back; results are viewed in the
// dashboard.
var ErrIngestSubmitOnly = errors.New("a monitor id can submit scans but cannot fetch a verdict; results appear in the Ossprey dashboard")

// ErrSkipped indicates the scan was skipped, for quota or because nothing in it was scannable.
type ErrSkipped struct {
	Message string
	ResetAt string
}

func (e *ErrSkipped) Error() string { return "scan skipped: " + e.Message }

// Validate submits the MiniBOM and returns the result OSSBOM payload (the API
// echoes a MiniBOM with vulnerabilities populated) plus the failing severity
// floor the scan was graded at. Callers decode the payload into a MiniBOM, then
// re-hydrate.
//
// The floor comes back separately because it is not part of the SBOM: it is a
// property of this scan, resolved per account when the scan was read, and the
// document itself has to stay an SBOM that other formats can carry. Empty when
// the API served none, which is what an older server looks like.
func (c *Client) Validate(ctx context.Context, mb ossbom.MiniBOM) (json.RawMessage, string, error) {
	// The ingest mount deliberately has no status endpoint: a monitor id is a
	// submit-only credential. Refuse here so the caller gets this instead of a
	// 404 from a route that was never meant to exist.
	if c.IngestToken != "" {
		return nil, "", ErrIngestSubmitOnly
	}
	status, respBody, err := c.postScan(ctx, mb)
	if err != nil {
		return nil, "", err
	}
	if status == http.StatusOK {
		// The documented 200 is a bare SBOM with no components and no envelope,
		// so it carries no floor. Nothing was found, so there is nothing to grade.
		return respBody, "", nil
	}
	var sr submitResponse
	if err := json.Unmarshal(respBody, &sr); err != nil {
		return nil, "", fmt.Errorf("decode 202 body: %w", err)
	}
	return c.waitForCompletion(ctx, sr.SBOMID, sr.ScanID)
}

func (c *Client) Submit(ctx context.Context, mb ossbom.MiniBOM) error {
	_, _, err := c.postScan(ctx, mb)
	return err
}

// redact strips the ingest token from an error before it can be printed.
//
// The token is the whole credential and it travels in the URL path, so every
// *url.Error Go builds for a refused connection, a DNS failure or a TLS problem
// carries it in full -- into terminal scrollback and CI logs, on every install.
// The wrapper keeps errors.As and errors.Is working on what it replaced.
func (c *Client) redact(err error) error {
	if err == nil || c.IngestToken == "" {
		return err
	}
	msg := strings.ReplaceAll(err.Error(), c.IngestToken, monitor.Redact(c.IngestToken))
	if msg == err.Error() {
		return err
	}
	return &redactedError{err: err, msg: msg}
}

type redactedError struct {
	err error
	msg string
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func (c *Client) postScan(ctx context.Context, mb ossbom.MiniBOM) (int, []byte, error) {
	body, err := json.Marshal(map[string]any{"sbom": mb})
	if err != nil {
		return 0, nil, fmt.Errorf("marshal sbom: %w", err)
	}

	endpoint, err := url.JoinPath(c.BaseURL, c.mount(), "scans")
	if err != nil {
		return 0, nil, fmt.Errorf("build url: %w", c.redact(err))
	}

	backoff := c.RetryBackoff
	if backoff == nil {
		backoff = defaultRetryBackoff
	}

	// A single dropped connection used to fail the whole scan with exit 1 --
	// the same exit code as "malware found", so a network blip in CI read as a
	// detection. Retry the transport and gateway failures that say nothing
	// about the SBOM; everything else is an answer and is returned as one.
	//
	// The submit endpoint has no idempotency key, so a retry after a failure
	// the backend had already accepted enqueues a second scan and spends a
	// second unit of quota. That is the accepted cost: quota exhaustion fails
	// open (ErrSkipped, exit 0) while the failure being fixed here fails closed
	// and looks like malware, and a user whose scan died would re-run the
	// command by hand anyway. Bounded at maxSubmitAttempts so the waste cannot
	// compound. Revisit if the API grows an idempotency key.
	var lastErr error
	for attempt := 1; attempt <= maxSubmitAttempts; attempt++ {
		if attempt > 1 {
			if err := sleepOrDone(ctx, backoff(attempt-1)); err != nil {
				return 0, nil, err
			}
		}

		// The reader is rebuilt per attempt: bytes.NewReader is consumed by the
		// first Do, so a retry reusing it would POST an empty body.
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(clientHeader, clientName())
		req.Header.Set(clientVersionHdr, Version)
		c.authenticate(req)

		status, respBody, err := c.doSubmit(req)
		// Graded before err, so a rejected credential is named even when its
		// response body never finished arriving.
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return 0, nil, c.refusal(status, respBody)
		}
		if err != nil {
			// A cancelled or expired context is not transient: retrying would
			// only fail the same way, once per remaining attempt.
			if ctx.Err() != nil {
				return 0, nil, explainTimeout(err, "submitting the scan")
			}
			lastErr = err
			continue
		}

		switch {
		case status == http.StatusOK || status == http.StatusAccepted:
			return status, respBody, nil
		case status == http.StatusTooManyRequests:
			return 0, nil, errors.New("rate limit exceeded")
		case retryable(status):
			lastErr = fmt.Errorf("submit failed (status %d): %s", status, truncate(string(respBody), 500))
		default:
			return 0, nil, fmt.Errorf("submit failed (status %d): %s", status, truncate(string(respBody), 500))
		}
	}

	return 0, nil, explainTimeout(lastErr, "submitting the scan")
}

// doSubmit sends one attempt and reads its body. Split out so the retry loop
// above can defer nothing and still close every response body it opens.
func (c *Client) doSubmit(req *http.Request) (int, []byte, error) {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("submit: %w", c.redact(err))
	}
	defer resp.Body.Close()
	// A truncated body is as transient as a refused connection, and swallowing
	// the read error here would surface it as a decode failure on a 202 -- a
	// definite-looking error the retry loop would not touch.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		// The status is returned alongside the error: it is the one thing that
		// did arrive, and a 401 whose body failed to read is still a rejected
		// credential, not a blip to retry.
		return resp.StatusCode, nil, fmt.Errorf("submit: read response: %w", c.redact(err))
	}
	return resp.StatusCode, body, nil
}

// doPoll sends one status poll and reads its body. A failure to read the body
// is returned as an error rather than ignored, so the caller counts it against
// the transient allowance instead of decoding a half-received response.
func (c *Client) doPoll(req *http.Request) (int, []byte, error) {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("poll status: %w", c.redact(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("poll status: read response: %w", c.redact(err))
	}
	return resp.StatusCode, body, nil
}

// waitForCompletion polls until the scan settles, returning the SBOM payload and
// the floor the API graded it at.
func (c *Client) waitForCompletion(ctx context.Context, sbomID, scanID string) (json.RawMessage, string, error) {
	endpoint, err := url.JoinPath(c.BaseURL, c.mount(), "scans/status")
	if err != nil {
		return nil, "", fmt.Errorf("build status url: %w", err)
	}

	backoff := c.PollBackoff
	if backoff == nil {
		backoff = defaultPollBackoff
	}

	// Consecutive transient failures, reset by any answer the API does give.
	var transient int
	var lastErr error
	var lastStatus string
	start := time.Now()
	timedOut := func() error {
		return &ErrVerdictTimeout{SBOMID: sbomID, ScanID: scanID, Waited: time.Since(start), LastStatus: lastStatus}
	}

	// The verdict deadline bounds backoffs and in-flight polls alike; ctx
	// stays separate so a caller's own cancellation is reported as such.
	vctx := ctx
	if c.VerdictTimeout > 0 {
		var cancel context.CancelFunc
		vctx, cancel = context.WithTimeout(ctx, c.VerdictTimeout)
		defer cancel()
	}

	// pollAttempts is a safety limit; the deadline is what normally ends the wait.
	for i := 1; i <= c.pollAttempts(); i++ {
		select {
		case <-ctx.Done():
			return nil, "", explainTimeout(ctx.Err(), "waiting for the scan verdict")
		case <-vctx.Done():
			if ctx.Err() != nil {
				return nil, "", explainTimeout(ctx.Err(), "waiting for the scan verdict")
			}
			return nil, "", timedOut()
		case <-time.After(backoff(i)):
		}

		req, err := http.NewRequestWithContext(vctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Content-Type", "application/json")
		c.authenticate(req)
		q := req.URL.Query()
		q.Set("sbom_id", sbomID)
		q.Set("scan_id", scanID)
		req.URL.RawQuery = q.Encode()

		// The poll gets the same tolerance as the submit, but spends the
		// existing attempt budget rather than adding sleeps of its own: it is
		// already a loop with a wait in it. The scan is running server-side
		// either way, so a blip here should cost a poll, not the verdict.
		status, body, err := c.doPoll(req)
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return nil, "", c.refusal(status, body)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, "", explainTimeout(err, "polling for the scan verdict")
			}
			if vctx.Err() != nil {
				return nil, "", timedOut()
			}
			lastErr = err
			if transient++; transient >= maxTransientPolls {
				return nil, "", explainTimeout(lastErr, "polling for the scan verdict")
			}
			continue
		}

		if status != http.StatusOK && status != http.StatusAccepted {
			err := fmt.Errorf("status poll failed (%d): %s", status, truncate(string(body), 500))
			if !retryable(status) {
				return nil, "", err
			}
			lastErr = err
			if transient++; transient >= maxTransientPolls {
				return nil, "", lastErr
			}
			continue
		}
		transient = 0

		var sr statusResponse
		if err := json.Unmarshal(body, &sr); err != nil {
			return nil, "", fmt.Errorf("decode status body: %w", err)
		}

		switch sr.Status {
		case "SUCCEEDED":
			if len(sr.Output) == 0 {
				return nil, "", errors.New("scan succeeded but returned no SBOM")
			}
			return sr.Output, sr.FailingSeverityFloor, nil
		case "SKIPPED":
			msg := sr.Message
			if msg == "" {
				msg = skipMessage(sr.Output)
			}
			return nil, "", &ErrSkipped{Message: msg, ResetAt: sr.ResetAt}
		case "FAILED":
			msg := sr.Message
			if msg == "" {
				msg = "Scan failed"
			}
			return nil, "", errors.New(msg)
		case "RUNNING", "QUEUED", "PENDING":
			lastStatus = sr.Status
			continue
		default:
			return nil, "", fmt.Errorf("unknown scan status: %q", sr.Status)
		}
	}

	return nil, "", timedOut()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
