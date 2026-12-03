package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeDependencyContents(t *testing.T) {
	contents := map[string][]byte{
		"go.mod": []byte("module example.com/app\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/text v0.21.0 // indirect\n)\n"),
		"package.json": []byte(`{
  "dependencies": {"react": "^18.3.1"},
  "devDependencies": {"vitest": "~2.1.0"},
  "peerDependencies": {"typescript": ">=5"}
}`),
		"requirements.txt": []byte("requests>=2.31,<3\nDjango==5.1.2; python_version >= \"3.10\"\n"),
		"pyproject.toml": []byte(`[project]
dependencies = [
  "httpx>=0.27",
  'pydantic~=2.0', # comment
]

[project.optional-dependencies]
dev = ["pytest>=8"]
`),
	}

	report := analyzeDependencyContents(contents)
	if report.Total != 10 {
		t.Fatalf("dependency total = %d, want 10; items: %#v; warnings: %#v", report.Total, report.Items, report.Warnings)
	}
	if len(report.Manifests) != 4 {
		t.Fatalf("manifest count = %d, want 4", len(report.Manifests))
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("warnings = %#v, want none", report.Warnings)
	}

	found := map[string]Dependency{}
	for _, item := range report.Items {
		found[item.Ecosystem+":"+item.Name] = item
	}
	if got := found["go:golang.org/x/text"].Scope; got != "indirect" {
		t.Fatalf("Go indirect scope = %q, want indirect", got)
	}
	if got := found["npm:vitest"].Scope; got != "development" {
		t.Fatalf("npm dev scope = %q, want development", got)
	}
	if got := found["python:Django"].Requirement; got != "==5.1.2" {
		t.Fatalf("Python version requirement = %q, want ==5.1.2", got)
	}
	if got := found["python:pytest"].Scope; got != "optional:dev" {
		t.Fatalf("optional Python scope = %q, want optional:dev", got)
	}
}

func TestParseRequirementsSkipsDirectURLsWithoutEchoingThem(t *testing.T) {
	secretURL := "private-package @ https://example.invalid/repo.whl?token=do-not-print"
	items, warnings := parseRequirementsFile("requirements.txt", []byte("requests>=2\n"+secretURL+"\n-r other.txt\n"))
	if len(items) != 1 {
		t.Fatalf("dependency count = %d, want 1", len(items))
	}
	if len(warnings) != 2 {
		t.Fatalf("warning count = %d, want 2", len(warnings))
	}
	for _, warning := range warnings {
		if strings.Contains(warning, "do-not-print") || strings.Contains(warning, "example.invalid") {
			t.Fatalf("warning exposed raw requirement content: %q", warning)
		}
	}
}

func TestParsePackageJSONInvalidAndNonStringValues(t *testing.T) {
	items, warnings := parsePackageJSON("package.json", []byte(`{"dependencies":{"valid":"^1.0.0","invalid":false}}`))
	if len(items) != 1 || items[0].Name != "valid" {
		t.Fatalf("items = %#v, want only valid string dependency", items)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %#v, want one warning", warnings)
	}

	items, warnings = parsePackageJSON("package.json", []byte(`{broken`))
	if len(items) != 0 || len(warnings) != 1 {
		t.Fatalf("invalid JSON result = %#v / %#v, want no items and one warning", items, warnings)
	}
}

func TestParsePackageJSONSkipsURLDependenciesWithoutEchoingCredentials(t *testing.T) {
	items, warnings := parsePackageJSON("package.json", []byte(`{"dependencies":{"safe":"^1.0.0","private":"git+https://user:secret@example.invalid/repo.git"}}`))
	if len(items) != 1 || items[0].Name != "safe" {
		t.Fatalf("items = %#v, want only safe dependency", items)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %#v, want one warning", warnings)
	}
	if strings.Contains(warnings[0], "secret") || strings.Contains(warnings[0], "example.invalid") {
		t.Fatalf("warning exposed URL credentials or host: %q", warnings[0])
	}
}

func TestParseGoModSingleAndGroupedRequire(t *testing.T) {
	items, warnings := parseGoMod("go.mod", []byte(`module example.com/app
require github.com/one/single v1.2.3
require (
  github.com/two/grouped v2.0.0 // indirect
)
`))
	if len(items) != 2 || len(warnings) != 0 {
		t.Fatalf("parseGoMod() = %#v, %#v; want two items and no warnings", items, warnings)
	}
	if items[1].Scope != "indirect" && items[0].Scope != "indirect" {
		t.Fatal("indirect dependency annotation was not recognized")
	}
}

func TestParsePyProjectOnlyReadsPEP621Sections(t *testing.T) {
	items, warnings := parsePyProject("pyproject.toml", []byte(`[tool.poetry.dependencies]
poetry-only = "^1.0"

[project]
name = "sample"
dependencies = ["requests>=2"]

[project.optional-dependencies]
test = ["pytest>=8"]
`))
	if len(items) != 2 {
		t.Fatalf("dependency count = %d, want 2: %#v", len(items), items)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %#v, want none", warnings)
	}
	for _, item := range items {
		if item.Name == "poetry-only" {
			t.Fatal("Poetry-specific table should not be interpreted as PEP 621 metadata")
		}
	}
}

func TestAnalyzeLocalReadsRootManifestsOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/app\nrequire example.com/lib v1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "package.json"), []byte(`{"dependencies":{"ignored":"1.0.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	report, err := Analyze(root)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if report.Dependencies.Total != 1 || len(report.Dependencies.Manifests) != 1 || report.Dependencies.Manifests[0] != "go.mod" {
		t.Fatalf("dependency report = %#v, want one root go.mod dependency", report.Dependencies)
	}
}

func TestDependencyManifestRecognition(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"go.mod", true},
		{"package.json", true},
		{"pyproject.toml", true},
		{"requirements.txt", true},
		{"requirements-dev.txt", true},
		{"nested/package.json", false},
		{"package-lock.json", false},
		{"Pipfile", false},
	}
	for _, tc := range cases {
		if got := isDependencyManifestPath(tc.path); got != tc.want {
			t.Errorf("isDependencyManifestPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestParseTOMLStringArray(t *testing.T) {
	items, err := parseTOMLStringArray("[\n  \"alpha>=1\",\n  'beta~=2',\n]")
	if err != nil {
		t.Fatalf("parseTOMLStringArray() error = %v", err)
	}
	if len(items) != 2 || items[0] != "alpha>=1" || items[1] != "beta~=2" {
		t.Fatalf("items = %#v, want two dependency strings", items)
	}
}
