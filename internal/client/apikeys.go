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
	"regexp"
	"strings"
	"time"

	"github.com/ossprey/ossprey-cli/internal/monitor"
)

// APIKey is the API's representation of a key. Key holds the secret value and
// is only ever populated in the creation response: the list endpoint redacts
// it. Active and LastUsed come only from the list endpoint.
type APIKey struct {
	ID      string `json:"id"`
	Key     string `json:"api_key"`
	Name    string `json:"name"`
	Created string `json:"created"`
	Expiry  string `json:"expiry"`
	// Active is nil when the service did not say.
	Active *bool `json:"-"`
	// LastUsed is "" when the key has never been used or when the service's
	// answer could not be read; LastUsedUnknown tells the two apart.
	LastUsed        string `json:"-"`
	LastUsedUnknown bool   `json:"-"`
}

// keyIDPattern is the shape of a key id: the service issues UUIDs, and
// anything outside this set could retarget a request (a dot segment, a slash)
// or forge output where the id is printed.
var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// apiKeyPrefix starts every API key's value.
const apiKeyPrefix = "ospy_"

// LooksLikeSecret reports whether s carries an API key or monitor token
// (ospy_..., ospi_...) in any case, for example pasted where a key's id or
// name belongs. Such text is never an id or a name, and must not land in a
// URL or a message.
func LooksLikeSecret(s string) bool {
	p := strings.ToLower(s)
	return strings.Contains(p, apiKeyPrefix) || strings.Contains(p, monitor.Prefix)
}

// ValidKeyID reports whether id is safe to put in a request path and in a
// suggested command. It never starts with a hyphen, which a command would read
// as a flag, and is never a secret, which matches the character set.
func ValidKeyID(id string) bool {
	return !LooksLikeSecret(id) && keyIDPattern.MatchString(id)
}

// validKeyValue reports whether a created key's secret is a single printable
// token: it is printed, piped into secret stores and pasted into CI, so a
// response that could forge output or smuggle a second line is refused.
func validKeyValue(k string) bool {
	if k == "" || len(k) > 512 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] <= ' ' || k[i] > '~' {
			return false
		}
	}
	return true
}

// errKeysNeedLogin: the key endpoints live on the dashboard mount, and an API
// key cannot manage API keys.
var errKeysNeedLogin = errors.New("managing API keys requires a browser login (run `ossprey login`)")

// CreateAPIKey creates a named API key expiring at the given time. Requires a
// bearer-token client (`ossprey login`): API-key management lives on the
// dashboard mount and API keys cannot mint other API keys.
func (c *Client) CreateAPIKey(ctx context.Context, name string, expiry time.Time) (*APIKey, error) {
	if c.BearerToken == "" {
		return nil, errors.New("creating an API key requires a browser login (run `ossprey login`)")
	}

	body, err := json.Marshal(map[string]string{
		"name":   name,
		"expiry": expiry.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal api key request: %w", err)
	}

	status, respBody, err := c.keysRequest(ctx, http.MethodPost, "", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create api key: %w", err)
	}
	// Any success is decoded, never printed as an error: its body holds the
	// new key's secret.
	if status/100 != 2 {
		return nil, c.apiError(status, respBody)
	}

	var key APIKey
	if err := json.Unmarshal(respBody, &key); err != nil {
		return nil, fmt.Errorf("decode api key response: %w", err)
	}
	if key.Key == "" {
		return nil, errors.New("api key response missing key")
	}
	if !validKeyValue(key.Key) {
		return nil, errors.New("api key response held a malformed key; nothing was printed")
	}
	if !ValidKeyID(key.ID) {
		// The key is still good; only the id is not safe to print in a
		// command, so the caller falls back to pointing at `keys list`.
		key.ID = ""
	}
	return &key, nil
}

// ListAPIKeys lists the caller's API keys, without their secret values.
func (c *Client) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	if c.BearerToken == "" {
		return nil, errKeysNeedLogin
	}
	status, body, err := c.keysRequest(ctx, http.MethodGet, "", nil)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	if status != http.StatusOK {
		return nil, c.apiError(status, body)
	}
	// Decoded loosely: a field of an unexpected type must not cost the user
	// the ids they need to revoke a key.
	var out struct {
		Keys *[]map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode api key list: %w", err)
	}
	// A response with no list is not "you have no keys".
	if out.Keys == nil {
		return nil, errors.New("decode api key list: the response held no key list")
	}
	keys := make([]APIKey, 0, len(*out.Keys))
	for _, raw := range *out.Keys {
		k := APIKey{
			ID:      rawString(raw["id"]),
			Name:    rawString(raw["name"]),
			Created: rawString(raw["created"]),
			Expiry:  rawString(raw["expiry"]),
		}
		// Only an explicit null means never used: a missing or unreadable
		// value is unknown, so nobody revokes a key in use on our say-so.
		switch v := raw["last_used"]; {
		case string(v) == "null":
		case validTimestamp(rawString(v)):
			k.LastUsed = rawString(v)
		default:
			k.LastUsedUnknown = true
		}
		// A pointer, so null stays unknown rather than reading as false.
		var active *bool
		if json.Unmarshal(raw["active"], &active) == nil {
			k.Active = active
		}
		// Every key the user has must be listable and revocable, so a key
		// whose id cannot be used fails the list rather than vanishing from it.
		if !ValidKeyID(k.ID) {
			return nil, errors.New("decode api key list: a key had a missing or malformed id")
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// DeleteAPIKey revokes one of the caller's API keys by id.
func (c *Client) DeleteAPIKey(ctx context.Context, id string) error {
	if c.BearerToken == "" {
		return errKeysNeedLogin
	}
	if !ValidKeyID(id) {
		return errors.New("that is not an API key id; `ossprey keys list` shows your keys and their ids")
	}
	status, body, err := c.keysRequest(ctx, http.MethodDelete, id, nil)
	if err != nil {
		return fmt.Errorf("revoke api key: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return c.apiError(status, body)
	}
	return nil
}

// keysRequest sends one request to /dashboard/v1/api-keys[/<id>]. The id is
// escaped as a single path segment, so it can never retarget the request.
func (c *Client) keysRequest(ctx context.Context, method, id string, body io.Reader) (int, []byte, error) {
	// The id joins the path, never the serialised URL: appended to a base
	// URL carrying a query or fragment it would vanish into that, and the
	// DELETE would hit the collection. ValidKeyID has already confined it to
	// one plain segment.
	elems := []string{"/dashboard/v1", "api-keys"}
	if id != "" {
		elems = append(elems, id)
	}
	endpoint, err := url.JoinPath(c.BaseURL, elems...)
	if err != nil {
		return 0, nil, fmt.Errorf("build url: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.authenticate(req)
	// A redirect is never an answer here: following one turned a DELETE into
	// a GET of the list, whose 200 read as a successful revocation. The 3xx
	// comes back as itself and is reported as an error.
	hc := *c.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		if resp.StatusCode >= 300 {
			// A refusal whose envelope arrived before the connection broke
			// is still an answer: classify what did arrive.
			return resp.StatusCode, respBody, nil
		}
		return resp.StatusCode, nil, fmt.Errorf("read response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

// validTimestamp reports whether s is an RFC 3339 time, as the service sends.
func validTimestamp(s string) bool {
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// rawString returns a JSON string value, or "" for null, a missing field or
// any other type.
func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
