// Package audit provides lightweight, local checks for common open-source
// repository maintenance files and development practices.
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

// Report contains the results of an inspection. Score measures checklist
// completeness only; it is not a security or quality score.
type Report struct {
	Target string  `json:"target"`
	Score  int     `json:"score"`
	Passed int     `json:"passed"`
	Total  int     `json:"total"`
	Checks []Check `json:"checks"`
}

// Analyze inspects target without modifying it or executing repository code.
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

	testFiles, err := hasTestFiles(absolute)
	if err != nil {
		return Report{}, fmt.Errorf("scan repository test files: %w", err)
	}

	checks := []Check{
		fileCheck(absolute, "readme", "Documentation", "A README explains what the project does and how to use it.", []string{"README", "README.md", "README.rst", "README.txt"}, "low", "README.md"),
		fileCheck(absolute, "license", "Licensing", "A license file explains how others may use and distribute the project.", []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"}, "high", "LICENSE"),
		fileCheck(absolute, "contributing", "Community", "Contribution guidelines explain how to propose and submit changes.", []string{"CONTRIBUTING.md", "CONTRIBUTING"}, "medium", "CONTRIBUTING.md"),
		fileCheck(absolute, "code-of-conduct", "Community", "A code of conduct sets expectations for community participation.", []string{"CODE_OF_CONDUCT.md", "CODE_OF_CONDUCT"}, "low", "CODE_OF_CONDUCT.md"),
		fileCheck(absolute, "security-policy", "Security", "A security policy tells users how to report vulnerabilities.", []string{"SECURITY.md", filepath.Join(".github", "SECURITY.md")}, "high", "SECURITY.md"),
		fileCheck(absolute, "gitignore", "Development", "A .gitignore keeps common generated and local files out of version control.", []string{".gitignore"}, "low", ".gitignore"),
		{
			ID:          "ci-workflow",
			Category:    "Automation",
			Description: "A GitHub Actions workflow can run repeatable checks automatically.",
			Passed:      hasWorkflow(absolute),
			Severity:    "medium",
			Path:        filepath.Join(".github", "workflows"),
		},
		{
			ID:          "tests",
			Category:    "Quality",
			Description: "Test files provide a repeatable way to verify expected behavior.",
			Passed:      testFiles,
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
		Target: absolute,
		Score:  passed * 100 / len(checks),
		Passed: passed,
		Total:  len(checks),
		Checks: checks,
	}, nil
}

func fileCheck(root, id, category, description string, candidates []string, severity, suggestedPath string) Check {
	passed := false
	for _, candidate := range candidates {
		if info, err := os.Stat(filepath.Join(root, candidate)); err == nil && info.Mode().IsRegular() {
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

func hasWorkflow(root string) bool {
	workflowDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yml" || ext == ".yaml" {
			return true
		}
	}
	return false
}

func hasTestFiles(root string) (bool, error) {
	found := false
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (name == ".git" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}

		relative, err := filepath.Rel(root, path)
		if err == nil && isInsideTestDirectory(relative) {
			found = true
			return fs.SkipAll
		}
		if looksLikeTestFile(entry.Name()) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	if err != nil && err != fs.SkipAll {
		return false, err
	}
	return found, nil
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

func isInsideTestDirectory(relativePath string) bool {
	for _, part := range strings.Split(filepath.ToSlash(relativePath), "/") {
		if part == "tests" || part == "__tests__" {
			return true
		}
	}
	return false
}
