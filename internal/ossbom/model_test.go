package ossbom

import (
	"encoding/json"
	"testing"
)

func TestAddComponent_FieldShape(t *testing.T) {
	// Raw `ossprey scan` output must serialize empty component collections as []
	// and {} rather than null; the platform rejected null (OSS-1574).
	s := New(Environment{})
	s.AddComponent(Component{Name: "foo", Version: "1", Type: "pypi"})

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var parsed struct {
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(parsed.Components) != 1 {
		t.Fatalf("components: got %d, want 1", len(parsed.Components))
	}

	c := parsed.Components[0]
	for _, key := range []string{"source", "env", "location"} {
		if _, ok := c[key].([]any); !ok {
			t.Errorf("%s: want []any, got %T (%v)", key, c[key], c[key])
		}
	}
	if _, ok := c["metadata"].(map[string]any); !ok {
		t.Errorf("metadata: want map[string]any, got %T (%v)", c["metadata"], c["metadata"])
	}
}

func TestAddComponent_PreservesSuppliedValues(t *testing.T) {
	s := New(Environment{})
	s.AddComponent(Component{
		Name:     "foo",
		Version:  "1",
		Type:     "pypi",
		Source:   []string{"cataloger"},
		Location: []string{"requirements.txt"},
		Metadata: map[string]any{"local": true},
	})

	c := s.Components[0]
	if len(c.Source) != 1 || c.Source[0] != "cataloger" {
		t.Errorf("Source: got %v, want [cataloger]", c.Source)
	}
	if len(c.Location) != 1 || c.Location[0] != "requirements.txt" {
		t.Errorf("Location: got %v, want [requirements.txt]", c.Location)
	}
	if c.Metadata["local"] != true {
		t.Errorf("Metadata[local]: got %v, want true", c.Metadata["local"])
	}
}

func TestAddComponent_DedupeMergeStaysNonNil(t *testing.T) {
	// The dedupe branch merges Source/Location instead of taking the normalized
	// copy, so it needs its own check.
	s := New(Environment{})
	s.AddComponent(Component{Name: "foo", Version: "1", Type: "pypi"})
	s.AddComponent(Component{Name: "foo", Version: "1", Type: "pypi"})

	if len(s.Components) != 1 {
		t.Fatalf("components: got %d, want 1", len(s.Components))
	}
	c := s.Components[0]
	if c.Source == nil || c.Env == nil || c.Location == nil || c.Metadata == nil {
		t.Errorf("nil collection after merge: %+v", c)
	}
}

// TOO_LARGE is a failure to verify, not a skip: counting it as unscanned would
// let it read as an unchecked package the forwarder lets through.
func TestTooLargeIsNotUnscanned(t *testing.T) {
	s := New(Environment{})
	s.AddComponent(Component{Name: "huge", Version: "1.0.0", Type: "npm"})
	s.AddComponent(Component{Name: "serde", Version: "1.0.200", Type: "cargo"})
	s.Findings = []Finding{
		{Purl: "pkg:npm/huge@1.0.0", Type: FindingTooLarge},
		{Purl: "pkg:npm/huge@1.0.0", Type: FindingTooLarge},
		{Purl: "pkg:cargo/serde@1.0.200", Type: "UNSUPPORTED"},
	}
	if got := s.Unscanned(); got != 1 {
		t.Errorf("Unscanned = %d, want 1 (UNSUPPORTED only)", got)
	}
	got := s.TooLarge()
	if len(got) != 1 || got[0].Purl != "pkg:npm/huge@1.0.0" {
		t.Errorf("TooLarge = %+v, want the one huge purl", got)
	}
}

// One component carrying a skip finding and a TOO_LARGE finding is still one
// unverified package.
func TestUnverifiedCountsEachComponentOnce(t *testing.T) {
	s := New(Environment{})
	s.AddComponent(Component{Name: "huge", Version: "1.0.0", Type: "npm"})
	s.AddComponent(Component{Name: "fine", Version: "1.0.0", Type: "npm"})
	s.Findings = []Finding{
		{Purl: "pkg:npm/huge@1.0.0", Type: "UNSUPPORTED"},
		{Purl: "pkg:npm/huge@1.0.0", Type: FindingTooLarge},
	}
	if got := s.Unverified(); got != 1 {
		t.Errorf("Unverified = %d, want 1", got)
	}
}

// ANALYSIS_FAILED arrives with the reason beside the description, and is
// unverified rather than unscanned, counted once per purl.
func TestAnalysisFailedIsUnverifiedOncePerPurl(t *testing.T) {
	s := New(Environment{})
	s.AddComponent(Component{Name: "slow", Version: "1.0.0", Type: "npm"})
	s.AddComponent(Component{Name: "huge", Version: "1.0.0", Type: "npm"})
	s.AddComponent(Component{Name: "fine", Version: "1.0.0", Type: "npm"})
	raw := `{"findings":[
		{"purl":"pkg:npm/slow@1.0.0","type":"ANALYSIS_FAILED","description":"The scan timed out.","reason":"timed_out"},
		{"purl":"pkg:npm/slow@1.0.0","type":"ANALYSIS_FAILED","description":"The scan timed out.","reason":"timed_out"},
		{"purl":"pkg:npm/huge@1.0.0","type":"TOO_LARGE","reason":"too_large"},
		{"purl":"pkg:npm/huge@1.0.0","type":"ANALYSIS_FAILED","reason":"worker_failed"}
	]}`
	if err := s.ApplyAPIResponse(json.RawMessage(raw)); err != nil {
		t.Fatal(err)
	}
	if got := s.Unscanned(); got != 0 {
		t.Errorf("Unscanned = %d, want 0", got)
	}
	if got := s.Unverified(); got != 2 {
		t.Errorf("Unverified = %d, want 2", got)
	}
	got := s.AnalysisFailed()
	if len(got) != 1 || got[0].Purl != "pkg:npm/slow@1.0.0" || got[0].Reason != "timed_out" || got[0].Description != "The scan timed out." {
		t.Errorf("AnalysisFailed = %+v, want slow alone, with its reason and description", got)
	}
}
