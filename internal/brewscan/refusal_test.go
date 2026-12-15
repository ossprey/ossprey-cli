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
