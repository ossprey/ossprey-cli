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

func TestDeleteAPIKey(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.EscapedPath()
		io.WriteString(w, `{"message":"API key deleted successfully"}`)
	}))
	defer srv.Close()

	if err := mustNewBearer(t, srv.URL, "jwt").DeleteAPIKey(context.Background(), "key 1/x"); err != nil {
		t.Fatalf("DeleteAPIKey: %v", err)
	}
	// The id is one path segment, whatever it holds.
	if gotMethod != http.MethodDelete || gotPath != "/dashboard/v1/api-keys/key%201%2Fx" {
		t.Errorf("request: %s %s", gotMethod, gotPath)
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
