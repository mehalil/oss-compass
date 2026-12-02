package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeEmptyRepository(t *testing.T) {
	root := t.TempDir()

	report, err := Analyze(root)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if report.Total != 8 {
		t.Fatalf("total checks = %d, want 8", report.Total)
	}
	if report.Passed != 0 || report.Score != 0 {
		t.Fatalf("empty repository report = passed %d, score %d; want 0 and 0", report.Passed, report.Score)
	}
	if report.Source != "local" {
		t.Fatalf("source = %q, want local", report.Source)
	}
}

func TestAnalyzeCompleteChecklist(t *testing.T) {
	root := t.TempDir()
	files := []string{
		"README.md", "LICENSE", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SECURITY.md", ".gitignore",
		filepath.Join(".github", "workflows", "ci.yml"), filepath.Join("internal", "audit", "audit_test.go"),
	}
	for _, name := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", name, err)
		}
		if err := os.WriteFile(path, []byte("sample\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(%q): %v", name, err)
		}
	}

	report, err := Analyze(root)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if report.Passed != report.Total || report.Score != 100 {
		t.Fatalf("complete repository report = passed %d/%d, score %d; want 8/8, 100", report.Passed, report.Total, report.Score)
	}
}

func TestAnalyzeRejectsFilePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "README.md")
	if err := os.WriteFile(path, []byte("sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(path); err == nil {
		t.Fatal("Analyze() error = nil, want a directory error")
	}
}

func TestLooksLikeTestFile(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{name: "audit_test.go", want: true},
		{name: "parser.spec.ts", want: true},
		{name: "test_parser.py", want: true},
		{name: "ParserTests.cs", want: true},
		{name: "main.go", want: false},
		{name: "README.md", want: false},
		{name: "test_data.txt", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := looksLikeTestFile(tc.name); got != tc.want {
				t.Fatalf("looksLikeTestFile(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestEmptyTestsDirectoryDoesNotPass(t *testing.T) {
	found := hasTestPaths(map[string]struct{}{})
	if found {
		t.Fatal("an empty test path set should not count as a test suite")
	}
}

func TestFilesUnderTestsDirectoryPass(t *testing.T) {
	files := map[string]struct{}{
		"tests/smoke/example.txt": {},
	}
	if !hasTestPaths(files) {
		t.Fatal("files under tests directory should be detected")
	}
}
