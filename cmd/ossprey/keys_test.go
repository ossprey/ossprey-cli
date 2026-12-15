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

// keysServer answers the key list with listBody and records each DELETE path,
// which it answers with deleteStatus.
func keysServer(t *testing.T, listBody string, deleteStatus int, deleted *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			io.WriteString(w, listBody)
		case http.MethodDelete:
			*deleted = append(*deleted, r.URL.Path)
			w.WriteHeader(deleteStatus)
			io.WriteString(w, `{"message":"API key deleted successfully"}`)
		default:
			t.Errorf("request: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const twoKeys = `{"keys":[
	{"id":"k-live","name":"ci-tom-a1","expiry":"2099-01-02T03:04:05+00:00","active":true},
	{"id":"k-gone","name":"ci-tom-b2","expiry":"2099-01-02T03:04:05+00:00","active":false}
]}`

func TestKeysRevoke(t *testing.T) {
	tests := []struct{ name, ref, wantPath, wantOut string }{
		{"by id", "k-live", "/dashboard/v1/api-keys/k-live", "Revoked API key k-live"},
		{"by name", "ci-tom-a1", "/dashboard/v1/api-keys/k-live", "Revoked API key ci-tom-a1"},
		{"an id not in your list goes to the service", "k-teammate", "/dashboard/v1/api-keys/k-teammate", "Revoked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seedLogin(t)
			var deleted []string
			srv := keysServer(t, twoKeys, http.StatusOK, &deleted)

			out, _, err := runKeys(t, "revoke", tt.ref, "--url", srv.URL)
			if err != nil {
				t.Fatalf("keys revoke: %v", err)
			}
			if len(deleted) != 1 || deleted[0] != tt.wantPath {
				t.Errorf("deleted %v, want [%s]", deleted, tt.wantPath)
			}
			if !strings.Contains(out, tt.wantOut) {
				t.Errorf("output: %q", out)
			}
		})
	}
}

func TestKeysRevokeByNameRefusesWhatItCannotPinDown(t *testing.T) {
	tests := []struct{ name, list, ref, want string }{
		{"two live keys share the name", `{"keys":[
			{"id":"k1","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":true},
			{"id":"k2","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":true}
		]}`, "laptop", "revoke it by id"},
		{"only an inactive key has the name", `{"keys":[
			{"id":"k1","name":"old laptop","expiry":"2099-01-02T03:04:05+00:00","active":false}
		]}`, "old laptop", "no API key"},
		{"no key has the name and it is not an id", twoKeys, "my laptop", "no API key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seedLogin(t)
			var deleted []string
			srv := keysServer(t, tt.list, http.StatusOK, &deleted)

			_, _, err := runKeys(t, "revoke", tt.ref, "--url", srv.URL)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to say %q", err, tt.want)
			}
			if len(deleted) != 0 {
				t.Errorf("revoked %v, want nothing revoked", deleted)
			}
		})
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
				if r.Method == http.MethodGet && tt.status != http.StatusUnauthorized {
					io.WriteString(w, `{"keys":[{"id":"k1","name":"laptop","active":true}]}`)
					return
				}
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
