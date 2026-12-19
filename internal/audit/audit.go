// Package audit provides lightweight checks for common open-source repository
// maintenance files and development practices.
package audit

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Check describes one repository checklist item.
type Check struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Passed      bool   `json:"passed"`
	Severity    string `json:"severity"`
	Path        string `json:"path"`
}

// Report contains repository health checks and a dependency declaration
// inventory. Score measures checklist completeness only; it is not a security
// or quality score.
type Report struct {
	Target          string              `json:"target"`
	Source          string              `json:"source"`
	DefaultBranch   string              `json:"default_branch,omitempty"`
	Score           int                 `json:"score"`
	Passed          int                 `json:"passed"`
	Total           int                 `json:"total"`
	Checks          []Check             `json:"checks"`
	Dependencies    DependencyReport    `json:"dependencies"`
	Vulnerabilities VulnerabilityReport `json:"vulnerabilities"`
}

// Analyze inspects a local directory without modifying it or executing code.
func Analyze(target string) (Report, error) {
	absolute, err := filepath.Abs(target)
	if err != nil {
		return Report{}, fmt.Errorf("resolve repository path: %w", err)
	}

	info, err := os.Stat(absolute)
	if err != nil {
		return Report{}, fmt.Errorf("open repository path: %w", err)
	}
	if !info.IsDir() {
		return Report{}, fmt.Errorf("repository path %q is not a directory", target)
	}

	paths := make([]string, 0, 128)
	err = filepath.WalkDir(absolute, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != absolute && (name == ".git" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		relative, err := filepath.Rel(absolute, path)
		if err != nil {
			return err
		}
		paths = append(paths, filepath.ToSlash(relative))
		return nil
	})
	if err != nil {
		return Report{}, fmt.Errorf("scan repository files: %w", err)
	}

	report := analyzePaths(absolute, "local", "", paths)
	manifests, warnings := readLocalDependencyManifests(absolute, paths)
	report.Dependencies = analyzeDependencyContents(manifests)
	report.Dependencies.Warnings = append(report.Dependencies.Warnings, warnings...)
	report.Vulnerabilities = scanVulnerabilities(report.Dependencies)
	return report, nil
}

func analyzePaths(target, source, defaultBranch string, paths []string) Report {
	files := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(path), "./")
		files[strings.ToLower(clean)] = struct{}{}
	}

	checks := []Check{
		pathCheck(files, "readme", "Documentation", "A README explains what the project does and how to use it.", []string{"README", "README.md", "README.rst", "README.txt"}, "low", "README.md"),
		pathCheck(files, "license", "Licensing", "A license file explains how others may use and distribute the project.", []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"}, "high", "LICENSE"),
		pathCheck(files, "contributing", "Community", "Contribution guidelines explain how to propose and submit changes.", []string{"CONTRIBUTING.md", "CONTRIBUTING"}, "medium", "CONTRIBUTING.md"),
		pathCheck(files, "code-of-conduct", "Community", "A code of conduct sets expectations for community participation.", []string{"CODE_OF_CONDUCT.md", "CODE_OF_CONDUCT"}, "low", "CODE_OF_CONDUCT.md"),
		pathCheck(files, "security-policy", "Security", "A security policy tells users how to report vulnerabilities.", []string{"SECURITY.md", ".github/SECURITY.md"}, "high", "SECURITY.md"),
		pathCheck(files, "gitignore", "Development", "A .gitignore keeps common generated and local files out of version control.", []string{".gitignore"}, "low", ".gitignore"),
		{
			ID:          "ci-workflow",
			Category:    "Automation",
			Description: "A GitHub Actions workflow can run repeatable checks automatically.",
			Passed:      hasWorkflowPath(files),
			Severity:    "medium",
			Path:        ".github/workflows",
		},
		{
			ID:          "tests",
			Category:    "Quality",
			Description: "Test files provide a repeatable way to verify expected behavior.",
			Passed:      hasTestPaths(files),
			Severity:    "medium",
			Path:        "tests/ or language-specific test files",
		},
	}

	passed := 0
	for _, check := range checks {
		if check.Passed {
			passed++
		}
	}

	return Report{
		Target:        target,
		Source:        source,
		DefaultBranch: defaultBranch,
		Score:         passed * 100 / len(checks),
		Passed:        passed,
		Total:         len(checks),
		Checks:        checks,
		Dependencies: DependencyReport{
			Manifests: make([]string, 0),
			Items:     make([]Dependency, 0),
			Warnings:  make([]string, 0),
		},
	}
}

func pathCheck(files map[string]struct{}, id, category, description string, candidates []string, severity, suggestedPath string) Check {
	passed := false
	for _, candidate := range candidates {
		if _, ok := files[strings.ToLower(filepath.ToSlash(candidate))]; ok {
			passed = true
			break
		}
	}
	return Check{
		ID:          id,
		Category:    category,
		Description: description,
		Passed:      passed,
		Severity:    severity,
		Path:        suggestedPath,
	}
}

func hasWorkflowPath(files map[string]struct{}) bool {
	const prefix = ".github/workflows/"
	for path := range files {
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yml" || ext == ".yaml" {
			return true
		}
	}
	return false
}

func hasTestPaths(files map[string]struct{}) bool {
	for path := range files {
		if looksLikeTestFile(filepath.Base(path)) || isInsideTestDirectory(path) {
			return true
		}
	}
	return false
}

func looksLikeTestFile(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, "_test.go"),
		strings.HasSuffix(lower, ".test.js"), strings.HasSuffix(lower, ".spec.js"),
		strings.HasSuffix(lower, ".test.ts"), strings.HasSuffix(lower, ".spec.ts"),
		strings.HasSuffix(lower, ".test.jsx"), strings.HasSuffix(lower, ".spec.jsx"),
		strings.HasSuffix(lower, ".test.tsx"), strings.HasSuffix(lower, ".spec.tsx"),
		strings.HasSuffix(lower, "_test.py"), (strings.HasPrefix(lower, "test_") && strings.HasSuffix(lower, ".py")),
		strings.HasSuffix(lower, "_test.rb"), strings.HasSuffix(lower, "_spec.rb"),
		strings.HasSuffix(lower, "test.java"), strings.HasSuffix(lower, "test.cs"), strings.HasSuffix(lower, "tests.cs"),
		strings.HasSuffix(lower, "test.php"):
		return true
	default:
		return false
	}
}

func isInsideTestDirectory(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "tests" || part == "__tests__" {
			return true
		}
	}
	return false
}
