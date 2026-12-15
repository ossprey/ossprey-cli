package brewscan

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/check"
	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

// A refused dependency lookup is not "no dependencies": the reason is printed
// even when the forwarder is quiet, so a role refusal cannot pass for a
// repository with nothing to expand. Other failures keep their reason for -v.
func TestExpandSaysWhyALookupWasRefused(t *testing.T) {
	specs := []check.Spec{{Name: "a/b", Version: "1"}, {Name: "c/d", Version: "1"}}
	tests := []struct {
		name    string
		err     error
		want    []string
		wantNot []string
	}{
		{
			name: "role refusal",
			err:  &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."},
			want: []string{"2 of 2", "refused", "You do not have permission to do that."},
		},
		{
			name: "account removed",
			err:  &client.APIError{StatusCode: 403, Code: client.CodeAccountRemoved, Message: "Your organisation has removed your access to Ossprey."},
			want: []string{"refused", "removed your access"},
		},
		{
			name: "expired login",
			err:  &client.APIError{StatusCode: 401},
			want: []string{"refused", "rejected (status 401)"},
		},
		{
			name:    "outage keeps its detail for verbose",
			err:     errors.New("repo sbom failed (status 502): upstream"),
			want:    []string{"2 of 2"},
			wantNot: []string{"refused", "upstream"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OSSPREY_VERBOSE", "") // the assertions are about quiet output
			stub(t, false)
			setRepoSBOM(func(string) ([]ossbom.Component, error) { return nil, tt.err })
			expand(context.Background(), Options{}, specs)
			out := errOut.(*bytes.Buffer).String()
			for _, s := range tt.want {
				if !strings.Contains(out, s) {
					t.Errorf("output %q lacks %q", out, s)
				}
			}
			for _, s := range tt.wantNot {
				if strings.Contains(out, s) {
					t.Errorf("output %q should not contain %q", out, s)
				}
			}
		})
	}
}

// Each distinct refusal is named: a role refusal must not hide behind an
// expired login on another repository, and an unrelated failure is not
// blamed on either.
func TestExpandNamesEachDistinctRefusal(t *testing.T) {
	t.Setenv("OSSPREY_VERBOSE", "") // the assertions are about quiet output
	stub(t, false)
	errsByRepo := map[string]error{
		"pkg:github/a/b@1": errors.New("repo sbom: timeout"),
		"pkg:github/c/d@1": &client.APIError{StatusCode: 401},
		"pkg:github/e/f@1": &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."},
		"pkg:github/g/h@1": &client.APIError{StatusCode: 403, Code: client.CodeForbidden, Message: "You do not have permission to do that."},
	}
	setRepoSBOM(func(purl string) ([]ossbom.Component, error) { return nil, errsByRepo[purl] })
	specs := []check.Spec{{Name: "a/b", Version: "1"}, {Name: "c/d", Version: "1"}, {Name: "e/f", Version: "1"}, {Name: "g/h", Version: "1"}}
	expand(context.Background(), Options{}, specs)
	out := errOut.(*bytes.Buffer).String()
	for _, want := range []string{"rejected (status 401)", "You do not have permission to do that.", "4 of 4"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}
	if strings.Count(out, "You do not have permission") != 1 {
		t.Errorf("a repeated refusal should be named once:\n%s", out)
	}
	if strings.Contains(out, "timeout") {
		t.Errorf("an unrelated failure's detail is verbose-only:\n%s", out)
	}
}
