package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListAPIKeys(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		io.WriteString(w, `{"keys":[
			{"id":"k1","name":"ci-a1","created":"2026-01-02T03:04:05Z","expiry":"2027-01-02T03:04:05Z","active":true,"last_used":"2026-12-01T00:00:00Z"},
			{"id":"k2","name":"old","created":"2025-01-02T03:04:05Z","expiry":"2026-01-02T03:04:05Z","active":false,"last_used":null}
		]}`)
	}))
	defer srv.Close()

	keys, err := mustNewBearer(t, srv.URL, "jwt").ListAPIKeys(context.Background())
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/dashboard/v1/api-keys" || gotAuth != "Bearer jwt" {
		t.Errorf("request: %s %s auth %q", gotMethod, gotPath, gotAuth)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}
	if k := keys[0]; k.ID != "k1" || k.Name != "ci-a1" || k.Active == nil || !*k.Active || k.LastUsed != "2026-12-01T00:00:00Z" || k.Key != "" {
		t.Errorf("first key: %+v", k)
	}
	if k := keys[1]; k.Active == nil || *k.Active || k.LastUsed != "" {
		t.Errorf("second key: %+v", k)
	}
}

// A field of an unexpected type must not lose the whole list: the ids are what
// the user needs to revoke a key.
func TestListAPIKeysToleratesOddFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"keys":[{"id":"k1","name":"n","active":"yes","last_used":1700000000}]}`)
	}))
	defer srv.Close()
	keys, err := mustNewBearer(t, srv.URL, "jwt").ListAPIKeys(context.Background())
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(keys) != 1 || keys[0].ID != "k1" || keys[0].Active != nil {
		t.Errorf("keys: %+v", keys)
	}
}

// A response that is not a key list must not read as "you have no keys".
func TestListAPIKeysRejectsMalformedResponses(t *testing.T) {
	for _, body := range []string{`{}`, `{"keys":null}`, `{"keys":"x"}`, `[]`, `{"keys":[{"name":"no id"}]}`, `{"keys":[{"id":"../x"}]}`} {
		t.Run(body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, body)
			}))
			defer srv.Close()
			if keys, err := mustNewBearer(t, srv.URL, "jwt").ListAPIKeys(context.Background()); err == nil {
				t.Errorf("accepted %s as %+v", body, keys)
			}
		})
	}
}

func TestDeleteAPIKey(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.EscapedPath()
		io.WriteString(w, `{"message":"API key deleted successfully"}`)
	}))
	defer srv.Close()

	const id = "3f2b6c1e-9a4d-4e57-8b1a-2c3d4e5f6a7b"
	if err := mustNewBearer(t, srv.URL, "jwt").DeleteAPIKey(context.Background(), id); err != nil {
		t.Fatalf("DeleteAPIKey: %v", err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/dashboard/v1/api-keys/"+id {
		t.Errorf("request: %s %s", gotMethod, gotPath)
	}
}

// An id is one path segment of a known shape. Dot segments, slashes and the
// like would retarget the DELETE, so they never reach the network.
func TestDeleteAPIKeyRejectsIDsThatCouldRetargetTheRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent for a bad id: %s %s", r.Method, r.URL.EscapedPath())
	}))
	defer srv.Close()
	c := mustNewBearer(t, srv.URL, "jwt")
	for _, id := range []string{"", " ", ".", "..", "a/b", "../keys", "a?b", "a#b", "a b", "k\n", strings.Repeat("a", 200)} {
		if err := c.DeleteAPIKey(context.Background(), id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

// A redirect is not a revocation: following a 303 turned the DELETE into a
// GET of the collection, whose 200 read as success.
func TestDeleteAPIKeyDoesNotFollowRedirects(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodDelete {
			io.WriteString(w, `{"keys":[]}`)
			return
		}
		http.Redirect(w, r, "/dashboard/v1/api-keys", http.StatusSeeOther)
	}))
	defer srv.Close()
	if err := mustNewBearer(t, srv.URL, "jwt").DeleteAPIKey(context.Background(), "k1"); err == nil {
		t.Fatal("a redirected revocation reported success")
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1: the redirect was followed", requests)
	}
}

func TestDeleteAPIKeyNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"status":"FAILED","error":"No API key found with that id","message":"No API key found with that id"}`)
	}))
	defer srv.Close()
	err := mustNewBearer(t, srv.URL, "jwt").DeleteAPIKey(context.Background(), "nope")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("err = %v, want a 404 *APIError", err)
	}
	if !strings.Contains(err.Error(), "No API key found with that id") {
		t.Errorf("message lost: %v", err)
	}
}

// Key management needs a login: the endpoints live on the dashboard mount,
// and an API key cannot manage keys.
func TestKeyManagementNeedsALogin(t *testing.T) {
	c := mustNew(t, "http://127.0.0.1:0", "key")
	for name, run := range map[string]func() error{
		"list":   func() error { _, err := c.ListAPIKeys(context.Background()); return err },
		"revoke": func() error { return c.DeleteAPIKey(context.Background(), "k1") },
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "ossprey login") {
			t.Errorf("%s: err = %v, want a login hint", name, err)
		}
	}
	if err := mustNewBearer(t, "http://127.0.0.1:0", "jwt").DeleteAPIKey(context.Background(), ""); err == nil {
		t.Error("an empty id was accepted")
	}
}

// A base URL with a query or fragment must not swallow the id: the DELETE
// would hit the collection and a 200 would read as a revocation.
func TestDeleteAPIKeyKeepsTheIDInThePath(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL + "?tenant=test", srv.URL + "/#frag", srv.URL + "/"} {
		gotPath = ""
		if err := mustNewBearer(t, base, "jwt").DeleteAPIKey(context.Background(), "k1"); err != nil {
			t.Fatalf("%s: %v", base, err)
		}
		if gotPath != "/dashboard/v1/api-keys/k1" {
			t.Errorf("%s: path %q (query %q)", base, gotPath, gotQuery)
		}
	}
}

// active:null is unknown, not inactive.
func TestListAPIKeysNullActiveIsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"keys":[{"id":"k1","active":null},{"id":"k2"},{"id":"k3","active":false}]}`)
	}))
	defer srv.Close()
	keys, err := mustNewBearer(t, srv.URL, "jwt").ListAPIKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if keys[0].Active != nil || keys[1].Active != nil || keys[2].Active == nil || *keys[2].Active {
		t.Errorf("active: %v %v %v", keys[0].Active, keys[1].Active, keys[2].Active)
	}
}

// Only an explicit null means a key was never used; a missing or unreadable
// value is unknown, so nobody revokes a key in use on our say-so.
func TestListAPIKeysLastUsed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"keys":[{"id":"k1","last_used":null},{"id":"k2"},{"id":"k3","last_used":17},{"id":"k4","last_used":"2026-12-01T00:00:00Z"},{"id":"k5","last_used":"never"}]}`)
	}))
	defer srv.Close()
	keys, err := mustNewBearer(t, srv.URL, "jwt").ListAPIKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		used    string
		unknown bool
	}{{"", false}, {"", true}, {"", true}, {"2026-12-01T00:00:00Z", false}, {"", true}} {
		if keys[i].LastUsed != want.used || keys[i].LastUsedUnknown != want.unknown {
			t.Errorf("key %d: LastUsed %q unknown %v, want %q %v", i, keys[i].LastUsed, keys[i].LastUsedUnknown, want.used, want.unknown)
		}
	}
}
