package main

import (
	"bytes"
	"context"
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
