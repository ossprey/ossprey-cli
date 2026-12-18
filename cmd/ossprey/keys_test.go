package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/client"
)

// seedLogin stores a valid login for the default tenant in a throwaway
// config dir.
func seedLogin(t *testing.T) {
	t.Helper()
	isolateConfig(t)
	storedDefaultLogin(t)
}

func runKeys(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runCmd(t, newKeysCmd(), args...)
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
	if gotAuth != "Bearer stored-token" {
		t.Errorf("auth: %q", gotAuth)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = f
		}
	}
	// Each row's last two columns are LAST USED and STATUS.
	for id, want := range map[string][2]string{
		"k-live": {"2026-12-01", "active"},
		"k-old":  {"never", "expired"},
		"k-off":  {"unknown", "inactive"},
		"k-odd":  {"unknown", "unknown"},
	} {
		f := rows[id]
		if len(f) < 3 || [2]string{f[len(f)-2], f[len(f)-1]} != want {
			t.Errorf("row %s = %v, want last used and status %v", id, f, want)
		}
	}
	if f := rows["k-live"]; len(f) != 6 || f[1] != "ci-a1" || f[2] != "2026-01-02" || f[3] != "2099-01-02" {
		t.Errorf("k-live row = %v", f)
	}
	if got := strings.Join(rows["ID"], " "); got != "ID NAME CREATED EXPIRES LAST USED STATUS" {
		t.Errorf("headings = %q", got)
	}
	if f := rows["k-off"]; len(f) < 2 || !strings.HasPrefix(f[1], "evil") {
		t.Errorf("k-off row = %v", f)
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("a key name reached the terminal unsanitised:\n%q", out)
	}
}

// Status is judged against a fixed clock, so each case says exactly one thing.
func TestKeyStatus(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	yes, no := true, false
	for name, tt := range map[string]struct {
		key  client.APIKey
		want string
	}{
		"active":                 {client.APIKey{Active: &yes, Expiry: "2027-01-01T00:00:00Z"}, "active"},
		"expired":                {client.APIKey{Active: &yes, Expiry: "2026-01-01T00:00:00Z"}, "expired"},
		"expires now":            {client.APIKey{Active: &yes, Expiry: "2026-06-01T00:00:00Z"}, "expired"},
		"revoked":                {client.APIKey{Active: &no, Expiry: "2027-01-01T00:00:00Z"}, "inactive"},
		"revoked beats expired":  {client.APIKey{Active: &no, Expiry: "2026-01-01T00:00:00Z"}, "inactive"},
		"active not sent":        {client.APIKey{Expiry: "2027-01-01T00:00:00Z"}, "unknown"},
		"expiry not a timestamp": {client.APIKey{Active: &yes, Expiry: "soon"}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := keyStatus(tt.key, now); got != tt.want {
				t.Errorf("keyStatus = %q, want %q", got, tt.want)
			}
		})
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
	{"id":"k-gone","name":"ci-tom-b2","expiry":"2099-01-02T03:04:05+00:00","active":false},
	{"id":"k-old","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":false},
	{"id":"k-new","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":true},
	{"id":"k-desk-old","name":"desktop","expiry":"2020-01-02T03:04:05+00:00","active":true},
	{"id":"k-desk","name":"desktop","expiry":"2099-01-02T03:04:05+00:00","active":true},
	{"id":"k-unknown","name":"old-ci","expiry":"2099-01-02T03:04:05+00:00"}
]}`

func TestKeysRevoke(t *testing.T) {
	tests := []struct{ name, ref, wantPath, wantOut string }{
		{"by id", "k-live", "/dashboard/v1/api-keys/k-live", "Revoked API key k-live"},
		{"by name", "ci-tom-a1", "/dashboard/v1/api-keys/k-live", "Revoked API key ci-tom-a1"},
		{"an id not in your list goes to the service", "k-teammate", "/dashboard/v1/api-keys/k-teammate", "Revoked"},
		{"by name, past a revoked key of the same name", "laptop", "/dashboard/v1/api-keys/k-new", "Revoked API key laptop"},
		{"by name, past an expired key of the same name", "desktop", "/dashboard/v1/api-keys/k-desk", "Revoked API key desktop"},
		{"by name, a key whose status is unknown", "old-ci", "/dashboard/v1/api-keys/k-unknown", "Revoked API key old-ci"},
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
		{"a live key and one of unknown status share the name", `{"keys":[
			{"id":"k1","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":true},
			{"id":"k2","name":"laptop","expiry":"2099-01-02T03:04:05+00:00"}
		]}`, "laptop", "revoke it by id"},
		{"only a revoked key has the name", `{"keys":[
			{"id":"k1","name":"laptop","expiry":"2099-01-02T03:04:05+00:00","active":false}
		]}`, "laptop", "already inactive"},
		{"only an expired key has the name", `{"keys":[
			{"id":"k1","name":"laptop","expiry":"2020-01-02T03:04:05+00:00","active":true}
		]}`, "laptop", "already expired"},
		{"an empty reference", `{"keys":[{"id":"k1","active":true}]}`, "", "say which key"},
		{"a blank reference", `{"keys":[{"id":"k1","name":" ","active":true}]}`, " ", "say which key"},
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

// A key's value pasted in place of its id must never be echoed, since stderr
// often lands in CI logs, and must never reach the service.
func TestKeysRevokeNeverEchoesAPastedSecret(t *testing.T) {
	secret := strings.Repeat("ab12", 16)
	for _, ref := range []string{"ospy_" + secret, "ospi_" + secret, "OSPY_" + secret, " ospy_" + secret} {
		t.Run(strings.TrimSpace(ref)[:5], func(t *testing.T) {
			seedLogin(t)
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				io.WriteString(w, twoKeys)
			}))
			defer srv.Close()

			out, errOut, err := runKeys(t, "revoke", ref, "--url", srv.URL)
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), "ossprey keys list") {
				t.Errorf("err %q should point at `ossprey keys list`", err)
			}
			for name, s := range map[string]string{"stdout": out, "stderr": errOut, "error": err.Error()} {
				if strings.Contains(strings.ToLower(s), secret) {
					t.Errorf("%s echoes the secret: %q", name, s)
				}
			}
			if len(requests) != 0 {
				t.Errorf("sent %v, want no request at all", requests)
			}
		})
	}
}

func TestShellArg(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.qa.ossprey.com":     "https://api.qa.ossprey.com",
		"http://127.0.0.1:8080/v1":       "http://127.0.0.1:8080/v1",
		"https://api.test/?tenant=a&x=1": `'https://api.test/?tenant=a&x=1'`,
		"https://api.test/it's":          `'https://api.test/it'\''s'`,
	} {
		if got := shellArg(in); got != want {
			t.Errorf("shellArg(%q) = %s, want %s", in, got, want)
		}
	}
}

// Every hint a keys command prints sends the user back to the server they
// chose, so following it never acts on a different environment.
func TestKeysHintsKeepAnExplicitURL(t *testing.T) {
	seedLogin(t)
	var deleted []string
	empty := keysServer(t, `{"keys":[]}`, http.StatusOK, &deleted)
	out, _, err := runKeys(t, "list", "--url", empty.URL)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ossprey init --no-scan --url " + empty.URL; !strings.Contains(out, want) {
		t.Errorf("empty list hint lacks %q:\n%s", want, out)
	}

	listed := keysServer(t, twoKeys, http.StatusOK, &deleted)
	_, errOut, err := runKeys(t, "list", "--url", listed.URL)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ossprey keys revoke <id or name> --url " + listed.URL; !strings.Contains(errOut, want) {
		t.Errorf("revoke hint lacks %q:\n%s", want, errOut)
	}

	_, _, err = runKeys(t, "revoke", "my laptop", "--url", listed.URL)
	if want := "ossprey keys list --url " + listed.URL; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to say %q", err, want)
	}
}

// With OSSPREY_API_URL set and no --url, `keys list` and the `init` its hint
// points to must reach the same server, so a key is never created on one
// environment while the list shows another.
func TestKeysAndInitReachTheSameServer(t *testing.T) {
	seedLogin(t)
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"id":"k","api_key":"ospy_x","name":"ci"}`)
			return
		}
		io.WriteString(w, `{"keys":[]}`)
	}))
	defer srv.Close()
	t.Setenv("OSSPREY_API_URL", srv.URL)

	out, _, err := runKeys(t, "list")
	if err != nil {
		t.Fatalf("keys list: %v", err)
	}
	// The hint names the server: the shell that follows it may not have the
	// variable set.
	if want := "--url " + srv.URL; !strings.Contains(out, want) {
		t.Errorf("hint lacks %q:\n%s", want, out)
	}
	if _, _, err := runInit(t, t.TempDir(), "--no-scan"); err != nil {
		t.Fatalf("init: %v", err)
	}
	want := []string{"GET /dashboard/v1/api-keys", "POST /dashboard/v1/api-keys"}
	if strings.Join(requests, ",") != strings.Join(want, ",") {
		t.Errorf("requests %v, want %v", requests, want)
	}
}
