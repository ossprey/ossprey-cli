package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/client"
)

// A refused lookup still fails open, as every other hook failure does, but it
// says the commit was not checked and why: a role refusal must never read as
// a clean commit or as an outage.
func TestPrecommitRefusalSaysWhy(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want []string
	}{
		{
			name: "role refusal",
			err:  &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."},
			want: []string{"refused", "not checked", "You do not have permission to do that.", "allowing commit"},
		},
		{
			name: "account removed",
			err:  &client.APIError{StatusCode: 403, Code: client.CodeAccountRemoved, Message: "Your organisation has removed your access to Ossprey."},
			want: []string{"refused", "not checked", "removed your access"},
		},
		{
			name: "expired credential",
			err:  &client.APIError{StatusCode: 401},
			want: []string{"refused", "not checked", "status 401"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubPrecommit(t, oneStagedPackage(),
				func(context.Context, string, string, []string) (client.MalwareCheck, error) {
					return client.MalwareCheck{}, tt.err
				})
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", "", false, &out); code != 0 {
				t.Fatalf("exit %d, want 0: a refusal fails open like any other hook failure", code)
			}
			got := out.String()
			for _, s := range tt.want {
				if !strings.Contains(got, s) {
					t.Errorf("output %q lacks %q", got, s)
				}
			}
			if strings.Contains(got, "unavailable") {
				t.Errorf("a refusal was reported as an outage: %q", got)
			}
		})
	}
}

// Malware an earlier batch confirmed blocks the commit even when a later batch
// was refused or failed: the refusal is named, and exit 1 wins.
func TestPrecommitMalwareBeatsALaterFailure(t *testing.T) {
	for name, failure := range map[string]error{
		"refusal": &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."},
		"outage":  errors.New("malware check failed (status 503): busy"),
	} {
		t.Run(name, func(t *testing.T) {
			stubPrecommit(t, oneStagedPackage(),
				func(context.Context, string, string, []string) (client.MalwareCheck, error) {
					return client.MalwareCheck{Malicious: []client.MalwareHit{{Purl: "pkg:npm/evil-pkg@1.2.3", Reason: "stealer"}}}, failure
				})
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", "", false, &out); code != 1 {
				t.Fatalf("exit %d, want 1: confirmed malware must block\n%s", code, out.String())
			}
			got := out.String()
			for _, want := range []string{"commit blocked", "evil-pkg", "not checked"} {
				if !strings.Contains(got, want) {
					t.Errorf("output %q lacks %q", got, want)
				}
			}
		})
	}
}

// Packages an earlier batch answered as unavailable still follow the policy
// when a later batch fails: an opted-in block is not undone by the failure.
// A refusal with nothing answered stays fail-open.
func TestPrecommitEarlierUnavailableFollowsThePolicyAfterAFailure(t *testing.T) {
	refusal := &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."}
	for _, tc := range []struct {
		policy string
		code   int
	}{{"block", 2}, {"warn", 0}} {
		t.Run(tc.policy, func(t *testing.T) {
			t.Setenv("OSSPREY_ON_UNAVAILABLE", tc.policy)
			stubPrecommit(t, twoStagedPackages(),
				func(context.Context, string, string, []string) (client.MalwareCheck, error) {
					return client.MalwareCheck{Unavailable: railsUnavailable}, refusal
				})
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", "", false, &out); code != tc.code {
				t.Fatalf("exit %d, want %d\n%s", code, tc.code, out.String())
			}
			if got := out.String(); !strings.Contains(got, "refused") || !strings.Contains(got, "rails@7.1.0") {
				t.Errorf("output should name the refusal and the unchecked package:\n%s", got)
			}
		})
	}
}

// After a partial failure the verbose summary must not claim packages were
// checked: only the ones answered were.
func TestPrecommitPartialFailureMakesNoCleanClaim(t *testing.T) {
	refusal := &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "no"}
	for _, policy := range []string{"warn", "allow"} {
		t.Run(policy, func(t *testing.T) {
			t.Setenv("OSSPREY_ON_UNAVAILABLE", policy)
			stubPrecommit(t, twoStagedPackages(),
				func(context.Context, string, string, []string) (client.MalwareCheck, error) {
					return client.MalwareCheck{Unavailable: railsUnavailable}, refusal
				})
			var out bytes.Buffer
			if code := runPrecommit(context.Background(), "https://api.test", "key", "", true, &out); code != 0 {
				t.Fatalf("exit %d\n%s", code, out.String())
			}
			if strings.Contains(out.String(), "none known-malicious") {
				t.Errorf("a partial check was summarised as clean:\n%s", out.String())
			}
		})
	}
}
