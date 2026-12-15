package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/auth"
)

// seedLogin stores a valid login in a throwaway config dir.
func seedLogin(t *testing.T) {
	t.Helper()
	t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir())
	if err := auth.Save(&auth.Credentials{
		Domain: "auth.test", ClientID: "cid", Audience: "https://api.test",
		AccessToken: "jwt", ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
}

func runKeys(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newKeysCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestKeysList(t *testing.T) {
	seedLogin(t)
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodGet || r.URL.Path != "/dashboard/v1/api-keys" {
			t.Errorf("request: %s %s", r.Method, r.URL.Path)
		}
		io.WriteString(w, `{"keys":[
			{"id":"k-live","name":"ci-a1","created":"2026-01-02T03:04:05.123456+00:00","expiry":"2099-01-02T03:04:05+00:00","active":true,"last_used":"2026-12-01T09:00:00+00:00"},
			{"id":"k-old","name":"old","created":"2025-01-02T03:04:05+00:00","expiry":"2026-01-02T03:04:05+00:00","active":true,"last_used":null},
			{"id":"k-off","name":"evil\u001b[2Jname","created":"2025-01-02T03:04:05+00:00","expiry":"2099-01-02T03:04:05+00:00","active":false},
			{"id":"k-odd","name":"odd","created":"2025","expiry":"soon","last_used":7}
		]}`)
	}))
	defer srv.Close()

	out, _, err := runKeys(t, "list", "--url", srv.URL)
	if err != nil {
		t.Fatalf("keys list: %v", err)
	}
	if gotAuth != "Bearer jwt" {
		t.Errorf("auth: %q", gotAuth)
	}
	for _, want := range []string{"ID", "NAME", "k-live", "ci-a1", "2026-01-02", "2099-01-02", "2026-12-01", "active", "k-old", "never", "expired", "k-off", "inactive", "k-odd", "unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("a key name reached the terminal unsanitised:\n%q", out)
	}
}

func TestKeysListEmpty(t *testing.T) {
	seedLogin(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"keys":[]}`)
	}))
	defer srv.Close()
	out, _, err := runKeys(t, "list", "--url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "no API keys") || !strings.Contains(out, "ossprey init --no-scan") {
		t.Errorf("empty list should say how to create a key:\n%s", out)
	}
}

func TestKeysRevoke(t *testing.T) {
	seedLogin(t)
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		io.WriteString(w, `{"message":"API key deleted successfully"}`)
	}))
	defer srv.Close()

	out, _, err := runKeys(t, "revoke", "k-live", "--url", srv.URL)
	if err != nil {
		t.Fatalf("keys revoke: %v", err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/dashboard/v1/api-keys/k-live" {
		t.Errorf("request: %s %s", gotMethod, gotPath)
	}
	if !strings.Contains(out, "Revoked API key k-live") {
		t.Errorf("output: %q", out)
	}
}

func TestKeysRevokeErrors(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		want    []string
		wantNot string
	}{
		{"not found", 404, `{"message":"No API key found with that id"}`, []string{"no API key", "ossprey keys list"}, ""},
		{"someone else's key", 403, `{"message":"You do not have permission to do that.","code":"forbidden"}`, []string{"forbidden", "admin of your team"}, "ossprey login"},
		{"expired login", 401, `{"message":"Unauthorized"}`, []string{"ossprey login"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seedLogin(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			_, _, err := runKeys(t, "revoke", "k1", "--url", srv.URL)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, s := range tt.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("err %q lacks %q", err, s)
				}
			}
			if tt.wantNot != "" && strings.Contains(err.Error(), tt.wantNot) {
				t.Errorf("err %q should not contain %q", err, tt.wantNot)
			}
		})
	}
}

func TestKeysNeedALogin(t *testing.T) {
	t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir())
	for _, args := range [][]string{{"list"}, {"revoke", "k1"}} {
		_, _, err := runKeys(t, append(args, "--url", "http://127.0.0.1:9")...)
		if err == nil || !strings.Contains(err.Error(), "ossprey login") {
			t.Errorf("%v: err = %v, want a login hint", args, err)
		}
	}
}

func TestKeysRevokeNeedsExactlyOneID(t *testing.T) {
	seedLogin(t)
	for _, args := range [][]string{{"revoke"}, {"revoke", "a", "b"}} {
		if _, _, err := runKeys(t, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
