package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mehalil/oss-compass/internal/audit"
)

func TestRunWritesJSONReport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--format", "json", t.TempDir()}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	var report struct {
		Total        int `json:"total"`
		Dependencies struct {
			Total int `json:"total"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if report.Total != 8 {
		t.Fatalf("total checks = %d, want 8", report.Total)
	}
	if report.Dependencies.Total != 0 {
		t.Fatalf("dependency total = %d, want 0 for an empty directory", report.Dependencies.Total)
	}
}

func TestRunRejectsUnsupportedFormat(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := run([]string{"--format", "yaml", t.TempDir()}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "unsupported format") {
		t.Fatalf("run() error = %v, want unsupported format error", err)
	}
}

func TestRunRejectsMultiplePaths(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := run([]string{".", ".."}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "at most one") {
		t.Fatalf("run() error = %v, want argument count error", err)
	}
}

func TestPrintTextIncludesDependencyInventory(t *testing.T) {
	var output bytes.Buffer
	printText(&output, audit.Report{
		Target: ".",
		Source: "local",
		Dependencies: audit.DependencyReport{
			Total:     1,
			Manifests: []string{"go.mod"},
			Items: []audit.Dependency{{
				Ecosystem:   "go",
				Name:        "example.com/lib",
				Requirement: "v1.2.3",
				Scope:       "direct",
				Manifest:    "go.mod",
			}},
		},
	})
	if !strings.Contains(output.String(), "Dependency inventory: 1 declarations across 1 manifest(s)") {
		t.Fatalf("text output missing dependency summary: %s", output.String())
	}
	if !strings.Contains(output.String(), "[go/direct] example.com/lib v1.2.3 (go.mod)") {
		t.Fatalf("text output missing dependency detail: %s", output.String())
	}
}
