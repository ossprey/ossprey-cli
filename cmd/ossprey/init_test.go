package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ossprey/ossprey-cli/internal/auth"
	"github.com/ossprey/ossprey-cli/internal/client"
)

func TestCreateCIKey_RetriesOnNameCollision(t *testing.T) {
	var names []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		names = append(names, body["name"])
		if len(names) == 1 {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"message": "API key name already exists for this user"})
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{
			"id": "k1", "api_key": "ospy_x", "name": body["name"], "expiry": body["expiry"],
		})
	}))
	defer ts.Close()

	key, err := createCIKey(context.Background(), ts.URL, "jwt", "", "", time.Hour)
	if key == nil || err != nil {
		t.Fatalf("want a key after retry, got %v, %v", key, err)
	}
	if len(names) != 2 {
		t.Fatalf("want 2 attempts, got %d (%v)", len(names), names)
	}
	if names[0] == names[1] {
		t.Errorf("retry reused the colliding name %q", names[0])
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "ci-") {
			t.Errorf("generated name %q missing ci- prefix", n)
		}
	}
}

func TestCreateCIKey_ExplicitNameNotRetried(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"message": "API key name already exists for this user"})
	}))
	defer ts.Close()

	if key, err := createCIKey(context.Background(), ts.URL, "jwt", "my-key", "", time.Hour); key != nil || err == nil {
		t.Fatalf("want no key and an error on conflict, got %+v, %v", key, err)
	}
	if calls != 1 {
		t.Errorf("want 1 attempt for an explicit name, got %d", calls)
	}
}

func TestCreateCIKey_ServerErrorIsNonFatal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"message": "boom"})
	}))
	defer ts.Close()

	// Returns the error rather than panicking or exiting: init decides whether
	// to carry on to the scan without a key.
	key, err := createCIKey(context.Background(), ts.URL, "jwt", "", "", time.Hour)
	if key != nil || err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("want no key and the service's reason on 500, got %+v, %v", key, err)
	}
}

func TestCreateCIKey_SendsExpiryAndBearer(t *testing.T) {
	var gotAuth, gotExpiry string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		gotExpiry = body["expiry"]
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"id": "k", "api_key": "ospy_x", "name": body["name"]})
	}))
	defer ts.Close()

	before := time.Now().Add(48 * time.Hour)
	if key, err := createCIKey(context.Background(), ts.URL, "jwt-token", "", "", 48*time.Hour); key == nil {
		t.Fatalf("want a key, got nil (%v)", err)
	}
	if gotAuth != "Bearer jwt-token" {
		t.Errorf("auth: got %q", gotAuth)
	}
	expiry, err := time.Parse(time.RFC3339, gotExpiry)
	if err != nil {
		t.Fatalf("expiry %q is not RFC3339: %v", gotExpiry, err)
	}
	if expiry.Before(before.Add(-time.Minute)) || expiry.After(before.Add(time.Minute)) {
		t.Errorf("expiry %s not ~48h from now", expiry)
	}
}

// A login stored against one tenant must not be reused when the flags name a
// different one — otherwise `init --audience <qa>` from a prod-logged-in machine
// silently sends a prod token to the QA API while reporting success.
func TestMatchesTenant(t *testing.T) {
	cases := []struct {
		name   string
		stored auth.Credentials
		cfg    auth.Config
		want   bool
	}{
		{
			name:   "same tenant",
			stored: auth.Credentials{Domain: "auth.ossprey.com", Audience: "https://api.ossprey.com"},
			cfg:    auth.Config{Domain: "auth.ossprey.com", Audience: "https://api.ossprey.com"},
			want:   true,
		},
		{
			name:   "different domain",
			stored: auth.Credentials{Domain: "auth.ossprey.com", Audience: "https://api.ossprey.com"},
			cfg:    auth.Config{Domain: "auth.qa.ossprey.com", Audience: "https://api.ossprey.com"},
			want:   false,
		},
		{
			name:   "different audience",
			stored: auth.Credentials{Domain: "auth.ossprey.com", Audience: "https://api.ossprey.com"},
			cfg:    auth.Config{Domain: "auth.ossprey.com", Audience: "https://api.qa.ossprey.com"},
			want:   false,
		},
		{
			// --client-id names a different Auth0 application; reusing a token
			// minted for another app is the same silent-ignore bug as domain.
			name: "different client id",
			stored: auth.Credentials{
				Domain: "auth.ossprey.com", ClientID: "app-a", Audience: "https://api.ossprey.com",
			},
			cfg: auth.Config{
				Domain: "auth.ossprey.com", ClientID: "app-b", Audience: "https://api.ossprey.com",
			},
			want: false,
		},
		{
			name: "all three match",
			stored: auth.Credentials{
				Domain: "auth.ossprey.com", ClientID: "app-a", Audience: "https://api.ossprey.com",
			},
			cfg: auth.Config{
				Domain: "auth.ossprey.com", ClientID: "app-a", Audience: "https://api.ossprey.com",
			},
			want: true,
		},
		{
			name:   "stored fields empty (older CLI) still reused",
			stored: auth.Credentials{},
			cfg:    auth.Config{Domain: "auth.ossprey.com", Audience: "https://api.ossprey.com"},
			want:   true,
		},
		{
			// Only the stored client id is known: nothing to contradict, reuse.
			name:   "stored client id but cfg empty",
			stored: auth.Credentials{ClientID: "app-a"},
			cfg:    auth.Config{Domain: "auth.ossprey.com"},
			want:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesTenant(&tc.stored, tc.cfg); got != tc.want {
				t.Errorf("matchesTenant: got %v, want %v", got, tc.want)
			}
		})
	}
}

// An over-limit --key-expiry should be rejected locally with a clear message,
// not surface as the generic "could not create an API key" warning after a
// pointless round trip.
func TestInitCmd_RejectsBadKeyExpiry(t *testing.T) {
	cases := []struct {
		expiry string
		want   string
	}{
		{"20000h", "cannot exceed 2 years"},
		{"0s", "must be positive"},
		{"-1h", "must be positive"},
	}
	for _, tc := range cases {
		t.Run(tc.expiry, func(t *testing.T) {
			cmd := newInitCmd()
			cmd.SetArgs([]string{".", "--key-expiry", tc.expiry})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err := cmd.Execute()
			if err == nil {
				t.Fatalf("--key-expiry %s: want an error, got nil", tc.expiry)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// --no-key means the expiry is never used, so it must not be validated. The run
// still fails (it needs a login, and 127.0.0.1:9 is closed) — but it must fail
// on the login, not on the expiry, which proves validation was skipped.
func TestInitCmd_KeyExpiryUncheckedWithNoKey(t *testing.T) {
	t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir()) // no stored login

	cmd := newInitCmd()
	cmd.SetArgs([]string{".",
		"--key-expiry", "20000h", // way over the 2-year cap
		"--no-key", "--no-scan",
		"--auth0-domain", "127.0.0.1:9",
	})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected a login failure, got success")
	}
	if strings.Contains(err.Error(), "key-expiry") {
		t.Errorf("--no-key should skip expiry validation, but got: %v", err)
	}
	if !strings.Contains(err.Error(), "device code") {
		t.Errorf("expected a device-code failure, got: %v", err)
	}
}

func TestInitCmd_Flags(t *testing.T) {
	cmd := newInitCmd()
	for _, name := range []string{"url", "key-name", "key-expiry", "no-key", "no-scan", "auth0-domain", "client-id", "audience"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("missing --%s flag", name)
		}
	}
	// The workflow-file step was dropped: init is CI-agnostic now, so this flag
	// must not quietly come back.
	if cmd.Flags().Lookup("no-workflow") != nil {
		t.Error("--no-workflow should no longer exist")
	}
	if cmd.Use != "init [path]" {
		t.Errorf("Use: got %q", cmd.Use)
	}
}

func TestGenerateKeyName(t *testing.T) {
	for _, owner := range []string{"", "tom", "abcdefgh"} {
		seen := map[string]bool{}
		for i := 0; i < 10; i++ {
			name := generateKeyName(owner)
			if len(name) > 20 {
				t.Errorf("name %q longer than the API's 20-char limit", name)
			}
			if strings.ContainsAny(name, " \t\n") {
				t.Errorf("name %q contains whitespace, which the API rejects", name)
			}
			want := "ci-"
			if owner != "" {
				want += owner + "-"
			}
			if !strings.HasPrefix(name, want) {
				t.Errorf("name %q missing %q prefix", name, want)
			}
			if seen[name] {
				t.Errorf("duplicate name %q", name)
			}
			seen[name] = true
		}
	}
}

func TestKeyOwnerIsAShortNameSafeFormOfTheLogin(t *testing.T) {
	subjectOnly := func(sub string) string {
		return "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+sub+`"}`)) + ".y"
	}
	tests := []struct{ name, idToken, want string }{
		{"email", idToken("tom@example.com"), "tom"},
		{"email with punctuation", idToken("Tom.Franks+ci@example.com"), "tomfrank"},
		{"no email", idToken(""), ""},
		{"only an Auth0 subject", subjectOnly("auth0|65a1b2c3"), ""},
		{"only a subject holding an email", subjectOnly("samlp|acme|person@example.com"), ""},
		{"an email claim that is not an address", idToken("tom"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateConfig(t)
			saveLogin(t, auth.Credentials{IDToken: tt.idToken, AccessToken: "jwt"})
			if got := keyOwner(); got != tt.want {
				t.Errorf("keyOwner() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKeyOwnerWithoutALoginIsEmpty(t *testing.T) {
	t.Setenv("OSSPREY_CONFIG_DIR", t.TempDir())
	if got := keyOwner(); got != "" {
		t.Errorf("keyOwner() = %q, want empty", got)
	}
}

// The scan is the user's choice. Flags answer up front; without them an
// interactive terminal gets asked, and a non-interactive one is skipped rather
// than silently doing extra work in someone's script.
func TestWantScan_Flags(t *testing.T) {
	cases := []struct {
		name                     string
		doScan, noScan, keyStdou bool
		wantRun                  bool
		reasonContains           string
	}{
		{name: "--scan wins", doScan: true, wantRun: true},
		{name: "--no-scan wins", noScan: true, wantRun: false, reasonContains: "--no-scan"},
		{name: "--key-stdout skips", keyStdou: true, wantRun: false, reasonContains: "--key-stdout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run, reason := wantScan(tc.doScan, tc.noScan, tc.keyStdou)
			if run != tc.wantRun {
				t.Errorf("run: got %v, want %v", run, tc.wantRun)
			}
			if tc.reasonContains != "" && !strings.Contains(reason, tc.reasonContains) {
				t.Errorf("reason %q does not mention %q", reason, tc.reasonContains)
			}
		})
	}
}

// Under `go test` stdin is not a terminal, so this also covers the
// non-interactive path: no flags means no scan, with a reason that tells the
// caller how to opt in.
func TestWantScan_NonInteractiveSkips(t *testing.T) {
	run, reason := wantScan(false, false, false)
	if run {
		t.Error("want no scan when stdin is not a terminal")
	}
	if !strings.Contains(reason, "--scan") {
		t.Errorf("reason %q should tell the user how to opt in", reason)
	}
}

func TestPromptYesNo(t *testing.T) {
	cases := []struct {
		input string
		def   bool
		want  bool
	}{
		{input: "y\n", def: false, want: true},
		{input: "Y\n", def: false, want: true},
		{input: "yes\n", def: false, want: true},
		{input: "n\n", def: true, want: false},
		{input: "no\n", def: true, want: false},
		{input: "\n", def: true, want: true},   // empty takes the default
		{input: "\n", def: false, want: false}, // ...either way
		{input: "", def: true, want: true},     // EOF takes the default
		{input: "", def: false, want: false},
		{input: "  yes  \n", def: false, want: true}, // whitespace tolerated
		{input: "banana\n", def: true, want: false},  // anything else is no
	}
	for _, tc := range cases {
		var out strings.Builder
		got := promptYesNo(strings.NewReader(tc.input), &out, "Scan?", tc.def)
		if got != tc.want {
			t.Errorf("promptYesNo(%q, def=%v): got %v, want %v", tc.input, tc.def, got, tc.want)
		}
		if !strings.Contains(out.String(), "Scan?") {
			t.Errorf("prompt not written for input %q: %q", tc.input, out.String())
		}
	}
}

// --key-stdout exists so the key can be piped; a scan verdict on stdout would
// corrupt the pipe, and --no-key would leave nothing to print.
func TestInitCmd_KeyStdoutConflicts(t *testing.T) {
	for _, args := range [][]string{
		{".", "--key-stdout", "--scan"},
		{".", "--key-stdout", "--no-key"},
		{".", "--scan", "--no-scan"},
	} {
		cmd := newInitCmd()
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err == nil {
			t.Errorf("%v: want a mutual-exclusion error, got nil", args)
		}
	}
}

func TestKeyValue(t *testing.T) {
	// "" is the signal submit.Validate reads as "use the stored login".
	if got := keyValue(nil); got != "" {
		t.Errorf("keyValue(nil): got %q, want empty", got)
	}
	if got := keyValue(&client.APIKey{Key: "ospy_x"}); got != "ospy_x" {
		t.Errorf("keyValue: got %q", got)
	}
}

// A key is only worth failing the run over when the user asked for nothing but
// the key: --no-scan, or --key-stdout, which implies no scan and would pipe an
// empty secret. Otherwise the scan still runs (OSS-1387's fail-open posture).
func TestKeyFailureIsFatal(t *testing.T) {
	for _, tc := range []struct {
		noScan, keyStdout, want bool
	}{
		{false, false, false},
		{true, false, true},
		{false, true, true},
		{true, true, true},
	} {
		if got := keyFailureIsFatal(tc.noScan, tc.keyStdout); got != tc.want {
			t.Errorf("keyFailureIsFatal(noScan=%v, keyStdout=%v) = %v, want %v", tc.noScan, tc.keyStdout, got, tc.want)
		}
	}
}

// The printed key carries its id and the CLI way to revoke it, and never sends
// a possibly Scan only user to the dashboard.
func TestPrintKeyIsCLIFirst(t *testing.T) {
	var out strings.Builder
	printKeyTo(&out, &client.APIKey{ID: "key-123", Name: "ci-a1", Key: "ospy_secret", Expiry: "2027-01-01"}, defaultAPIURL)
	got := out.String()
	for _, want := range []string{"key-123", "ospy_secret", "ossprey keys revoke key-123", "ossprey init --no-scan"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "dashboard") {
		t.Errorf("output sends the user to the dashboard:\n%s", got)
	}
}

// Run against another server, every command init suggests targets that
// server too, and CI is told which server to use.
func TestInitGuidanceKeepsTheServer(t *testing.T) {
	t.Setenv("OSSPREY_API_URL", "")
	const qa = "https://api.qa.example"
	var out strings.Builder
	printKeyTo(&out, &client.APIKey{ID: "key-123", Name: "ci-a1", Key: "ospy_secret", Expiry: "2027-01-01"}, qa)
	printNextStepsTo(&out, true, qa)
	got := out.String()
	for _, want := range []string{
		"ossprey init --no-scan --url " + qa,
		"ossprey keys revoke key-123 --url " + qa,
		"ossprey keys list --url " + qa,
		"OSSPREY_API_URL to " + qa,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

// Key metadata is printed as it came over the wire, so it goes through
// apitext; a key with no usable id points at `keys list` instead of a command.
func TestPrintKeySanitisesMetadata(t *testing.T) {
	var out strings.Builder
	printKeyTo(&out, &client.APIKey{Name: "ci\nx", Key: "ospy_secret", Expiry: "2027\n\x1b[2Jforged"}, defaultAPIURL)
	got := out.String()
	if strings.Contains(got, "\x1b") || strings.Contains(got, "2027\n") {
		t.Errorf("metadata reached the terminal unsanitised:\n%q", got)
	}
	if !strings.Contains(got, "ossprey keys list") || strings.Contains(got, "ossprey keys revoke  ") {
		t.Errorf("no-id key should point at keys list:\n%s", got)
	}
}

// Only a name collision (an uncoded 409) earns a fresh name; a coded 409 such
// as retry is the service's answer and comes back as itself.
func TestCreateCIKey_CodedConflictIsNotANameCollision(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusConflict)
		io.WriteString(w, `{"message":"The organisation changed while this request was in flight. Please try again.","code":"retry"}`)
	}))
	defer ts.Close()
	_, err := createCIKey(context.Background(), ts.URL, "jwt", "", "", time.Hour)
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
	if err == nil || !strings.Contains(err.Error(), "try again") {
		t.Errorf("err = %v, want the service's reason", err)
	}
}
