package submit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/client"
	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

// A read-only member's refusal is not a failed scan: Validate succeeds and
// every component carries an ANALYSIS_FAILED finding with reason read_only and
// the service's message, so each caller's policy for an unchecked package
// applies. Submit (passive) has no verdict to record and returns the error.
func TestValidate_ReadOnlyMarksEveryComponentNotScanned(t *testing.T) {
	isolate(t)
	const msg = "Ossprey has no result for this package yet."
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"code":"read_only","message":"`+msg+`"}`)
	}))
	defer srv.Close()

	sbom := newSBOM()
	if err := Validate(context.Background(), sbom, srv.URL, "test-key"); err != nil {
		t.Fatalf("Validate: %v, want nil", err)
	}
	if len(sbom.Components) == 0 || len(sbom.Findings) != len(sbom.Components) {
		t.Fatalf("findings = %+v for %d components", sbom.Findings, len(sbom.Components))
	}
	for i, f := range sbom.Findings {
		want := ossbom.Finding{Purl: sbom.Components[i].Purl(), Type: ossbom.FindingAnalysisFailed, Description: msg, Reason: ossbom.ReasonReadOnly}
		if f != want {
			t.Errorf("finding %d = %+v, want %+v", i, f, want)
		}
	}
	if got := sbom.Unverified(); got != len(sbom.Components) {
		t.Errorf("Unverified = %d, want every component", got)
	}

	if err := Post(context.Background(), newSBOM(), srv.URL, "test-key", ""); !errors.As(err, new(*client.ErrReadOnly)) {
		t.Errorf("Post: err = %T %v, want *client.ErrReadOnly", err, err)
	}
}
