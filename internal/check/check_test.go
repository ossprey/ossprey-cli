package check

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ossprey/ossprey-cli/internal/ossbom"
)

func TestParseSpec(t *testing.T) {
	tests := []struct {
		name        string
		ecosystem   string
		token       string
		wantEco     string
		wantName    string
		wantVersion string
		wantErr     bool
	}{
		{name: "npm name@version", ecosystem: "npm", token: "lodash@4.17.21", wantEco: "npm", wantName: "lodash", wantVersion: "4.17.21"},
		{name: "npm bare", ecosystem: "npm", token: "lodash", wantEco: "npm", wantName: "lodash", wantVersion: ""},
		{name: "npm scoped pinned", ecosystem: "npm", token: "@babel/core@7.0.0", wantEco: "npm", wantName: "@babel/core", wantVersion: "7.0.0"},
		{name: "npm scoped bare", ecosystem: "npm", token: "@babel/core", wantEco: "npm", wantName: "@babel/core", wantVersion: ""},
		{name: "pypi ==", ecosystem: "pypi", token: "requests==2.31.0", wantEco: "pypi", wantName: "requests", wantVersion: "2.31.0"},
		{name: "pypi bare", ecosystem: "pypi", token: "requests", wantEco: "pypi", wantName: "requests", wantVersion: ""},
		{name: "pypi range strips version", ecosystem: "pypi", token: "requests>=2.0", wantEco: "pypi", wantName: "requests", wantVersion: ""},
		{name: "pypi @ friendly form", ecosystem: "pypi", token: "requests@2.31.0", wantEco: "pypi", wantName: "requests", wantVersion: "2.31.0"},
		{name: "pypi @ url is not a registry package", ecosystem: "pypi", token: "mypkg@git+https://x/y", wantErr: true},
		{name: "pypi alias pip", ecosystem: "pip", token: "flask==3.0", wantEco: "pypi", wantName: "flask", wantVersion: "3.0"},
		{name: "npm alias yarn", ecosystem: "yarn", token: "react@18.2.0", wantEco: "npm", wantName: "react", wantVersion: "18.2.0"},
		{name: "cargo name@version", ecosystem: "cargo", token: "serde@1.0.228", wantEco: "cargo", wantName: "serde", wantVersion: "1.0.228"},
		{name: "cargo bare", ecosystem: "cargo", token: "serde", wantEco: "cargo", wantName: "serde", wantVersion: ""},
		{name: "cargo alias rust", ecosystem: "rust", token: "serde", wantEco: "cargo", wantName: "serde", wantVersion: ""},
		{name: "cargo alias crates.io", ecosystem: "crates.io", token: "serde", wantEco: "cargo", wantName: "serde", wantVersion: ""},
		{name: "bad ecosystem", ecosystem: "maven", token: "serde", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := ParseSpec(tt.ecosystem, tt.token)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err: got %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if s.Ecosystem != tt.wantEco || s.Name != tt.wantName || s.Version != tt.wantVersion {
				t.Errorf("ParseSpec(%q,%q) = %+v, want eco=%q name=%q version=%q",
					tt.ecosystem, tt.token, s, tt.wantEco, tt.wantName, tt.wantVersion)
			}
		})
	}
}

func TestRun_DryRunMalicious(t *testing.T) {
	sbom, err := Run(context.Background(), Options{
		Specs:           []Spec{{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}},
		DryRunMalicious: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(sbom.Components) != 1 {
		t.Fatalf("components: got %d, want 1", len(sbom.Components))
	}
	if len(sbom.Vulnerabilities) != 1 {
		t.Fatalf("vulnerabilities: got %d, want 1", len(sbom.Vulnerabilities))
	}
	if !strings.Contains(sbom.Vulnerabilities[0].Purl, "pkg:pypi/requests@2.31.0") {
		t.Errorf("vuln purl: got %q", sbom.Vulnerabilities[0].Purl)
	}
}

func TestRun_DryRunSafe(t *testing.T) {
	sbom, err := Run(context.Background(), Options{
		Specs: []Spec{
			{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
			{Ecosystem: "pypi", Name: "flask", Version: "3.0.0"},
		},
		DryRunSafe: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(sbom.Components) != 2 {
		t.Fatalf("components: got %d, want 2", len(sbom.Components))
	}
	if len(sbom.Vulnerabilities) != 0 {
		t.Errorf("vulnerabilities: got %d, want 0", len(sbom.Vulnerabilities))
	}
}

func TestRun_SetsScanName(t *testing.T) {
	tests := []struct {
		name  string
		specs []Spec
		want  string
	}{
		{
			name:  "single spec",
			specs: []Spec{{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}},
			want:  "requests@2.31.0",
		},
		{
			name: "multiple specs",
			specs: []Spec{
				{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
				{Ecosystem: "pypi", Name: "flask", Version: "3.0.0"},
			},
			want: "lodash@4.17.21, flask@3.0.0",
		},
		{
			name: "a resolved tree lists three and counts the rest",
			specs: []Spec{
				{Ecosystem: "npm", Name: "express", Version: "4.21.2"},
				{Ecosystem: "npm", Name: "accepts", Version: "1.3.8"},
				{Ecosystem: "npm", Name: "body-parser", Version: "1.20.3"},
				{Ecosystem: "npm", Name: "bytes", Version: "3.1.2"},
				{Ecosystem: "npm", Name: "debug", Version: "2.6.9"},
			},
			want: "express@4.21.2, accepts@1.3.8, body-parser@1.20.3 and 2 more",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := Run(context.Background(), Options{Specs: tt.specs, DryRunSafe: true})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if sbom.Name != tt.want {
				t.Errorf("sbom.Name = %q, want %q", sbom.Name, tt.want)
			}
			// env.Project drives the dashboard scan name; must not be the host.
			if sbom.Env.Project != tt.want {
				t.Errorf("env.Project = %q, want %q", sbom.Env.Project, tt.want)
			}
		})
	}
}

func TestRun_Errors(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{name: "no specs", opts: Options{DryRunSafe: true}},
		{name: "missing version", opts: Options{Specs: []Spec{{Ecosystem: "npm", Name: "lodash"}}, DryRunSafe: true}},
		{name: "bad ecosystem", opts: Options{Specs: []Spec{{Ecosystem: "maven", Name: "serde", Version: "1.0"}}, DryRunSafe: true}},
		{name: "empty name", opts: Options{Specs: []Spec{{Ecosystem: "npm", Version: "1.0"}}, DryRunSafe: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Run(context.Background(), tt.opts); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestRun_SubmitOnly_PostsWithoutVerdict(t *testing.T) {
	var posted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/v1/scans":
			posted = true
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"sbom_id":"sb1","scan_id":"sc1"}`)
		case "/public/v1/scans/status":
			t.Error("SubmitOnly must not poll the status endpoint")
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	sbom, err := Run(context.Background(), Options{
		Specs:      []Spec{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}},
		APIURL:     srv.URL,
		APIKey:     "test-key",
		SubmitOnly: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !posted {
		t.Error("SubmitOnly run never posted the SBOM")
	}
	if len(sbom.Vulnerabilities) != 0 {
		t.Errorf("SubmitOnly must not apply a verdict; got %d vulnerabilities", len(sbom.Vulnerabilities))
	}
}

func TestRunAddsExtraComponents(t *testing.T) {
	sbom, err := Run(context.Background(), Options{
		Specs:      []Spec{{Ecosystem: "github", Name: "o/r", Version: "abc"}},
		Extra:      []ossbom.Component{{Name: "regex", Version: "1.0", Type: "cargo"}, {Name: "o/r", Version: "abc", Type: "github"}},
		DryRunSafe: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sbom.Components) != 2 {
		t.Errorf("components = %v, want the spec plus regex (duplicate dropped)", sbom.Components)
	}
}
