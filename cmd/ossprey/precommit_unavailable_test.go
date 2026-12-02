package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/precommit"
)

// twoStagedPackages stages an npm package and a RubyGems one, the latter in a
// lookup-only ecosystem the service may answer as unavailable.
func twoStagedPackages() func(context.Context, string) (precommit.Delta, error) {
	return func(context.Context, string) (precommit.Delta, error) {
		return precommit.Delta{Packages: []precommit.Package{
			{Type: "npm", Name: "evil-pkg", Version: "1.2.3", Path: "package-lock.json"},
			{Type: "gem", Name: "rails", Version: "7.1.0", Path: "Gemfile.lock"},
		}}, nil
	}
}

func answer(res client.MalwareCheck) func(context.Context, string, string, []string) (client.MalwareCheck, error) {
	return func(context.Context, string, string, []string) (client.MalwareCheck, error) { return res, nil }
}

var railsUnavailable = []client.MalwareUnchecked{{Purl: "pkg:gem/rails@7.1.0", Reason: "known-malware data could not be read\x1b[31m"}}

func TestPrecommitUnavailablePolicy(t *testing.T) {
	cases := []struct {
		name, flag, env string
		verbose         bool
		code            int
		want, wantNot   []string
	}{
		{name: "default warns", code: 0,
			want: []string{"ossprey: warning: rails@7.1.0 (gem, from Gemfile.lock) was not checked for malware: known-malware data could not be read"}, wantNot: []string{"commit blocked"}},
		{name: "env block", env: "block", code: 2,
			want:    []string{"commit blocked", "rails@7.1.0 (gem, from Gemfile.lock) was not checked for malware", "set OSSPREY_ON_UNAVAILABLE=warn"},
			wantNot: []string{"--on-unavailable"}},
		{name: "flag block names the flag", flag: "block", code: 2,
			want:    []string{"commit blocked", "run the hook with --on-unavailable=warn"},
			wantNot: []string{"OSSPREY_ON_UNAVAILABLE"}},
		{name: "flag block wins over env warn", flag: "block", env: "warn", code: 2,
			want:    []string{"commit blocked", "--on-unavailable=warn"},
			wantNot: []string{"OSSPREY_ON_UNAVAILABLE"}},
		{name: "env warn", env: "warn", code: 0,
			want: []string{"ossprey: warning: rails@7.1.0 (gem, from Gemfile.lock) was not checked for malware"}, wantNot: []string{"commit blocked"}},
		{name: "allow is quiet", env: "allow", code: 0},
		{name: "allow verbose names it", env: "allow", verbose: true, code: 0,
			want: []string{"was not checked for malware", "OSSPREY_ON_UNAVAILABLE=allow", "1 staged package(s) checked"}},
		{name: "flag allow verbose names the flag", flag: "allow", env: "block", verbose: true, code: 0,
			want: []string{"(--on-unavailable=allow)"}, wantNot: []string{"OSSPREY_ON_UNAVAILABLE"}},
		{name: "flag wins over env", flag: "warn", env: "block", code: 0, want: []string{"ossprey: warning:"}},
		{name: "typo blocks, named", env: "of", code: 2,
			want: []string{`OSSPREY_ON_UNAVAILABLE: "of" is not an unavailable policy`, "treating it as block", "commit blocked"}},
		{name: "flag typo blocks, named", flag: "nope", code: 2,
			want: []string{"--on-unavailable:", "commit blocked", "--on-unavailable=warn"}, wantNot: []string{"OSSPREY_ON_UNAVAILABLE=warn"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OSSPREY_ON_UNAVAILABLE", tc.env)
			stubPrecommit(t, twoStagedPackages(), answer(client.MalwareCheck{Unavailable: railsUnavailable}))
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", tc.flag, tc.verbose, &out); code != tc.code {
				t.Fatalf("exit = %d, want %d; output:\n%s", code, tc.code, out.String())
			}
			got := out.String()
			if tc.want == nil && got != "" {
				t.Errorf("want no output, got %q", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(got, w) {
					t.Errorf("output has %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "\x1b") {
				t.Errorf("the server's reason reached the terminal unsanitised: %q", got)
			}
		})
	}
}

func TestPrecommitIgnoresAPolicyTypoWhenNothingIsUnavailable(t *testing.T) {
	t.Setenv("OSSPREY_ON_UNAVAILABLE", "of")
	stubPrecommit(t, twoStagedPackages(), answer(client.MalwareCheck{}))
	var out bytes.Buffer
	if code := runPrecommit(context.Background(), "https://api.test", "key", "", false, &out); code != 0 || out.Len() != 0 {
		t.Errorf("exit = %d, output %q; want a silent 0", code, out.String())
	}
}

// Malware always refuses the commit with exit 1, whatever the unavailable
// policy, and names the unchecked packages beside it, allow included. It never
// advises changing the policy, since that would not let the commit through.
func TestPrecommitMalwareBlocksUnderEveryUnavailablePolicy(t *testing.T) {
	cases := []struct{ name, flag, env string }{
		{name: "default"},
		{name: "env warn", env: "warn"},
		{name: "env allow", env: "allow"},
		{name: "env block", env: "block"},
		{name: "flag block", flag: "block"},
		{name: "env typo", env: "of"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OSSPREY_ON_UNAVAILABLE", tc.env)
			stubPrecommit(t, twoStagedPackages(), answer(client.MalwareCheck{
				Malicious:   []client.MalwareHit{{Purl: "pkg:npm/evil-pkg@1.2.3", Reason: "exfiltrates env vars"}},
				Unavailable: railsUnavailable,
			}))
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", tc.flag, false, &out); code != 1 {
				t.Fatalf("exit = %d, want 1; output:\n%s", code, out.String())
			}
			got := out.String()
			for _, w := range []string{"commit blocked — known malicious package(s) staged", "rails@7.1.0 (gem, from Gemfile.lock) was not checked for malware"} {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "=warn to let it through") {
				t.Errorf("advised changing the unavailable policy beside a malware block:\n%s", got)
			}
		})
	}
}
