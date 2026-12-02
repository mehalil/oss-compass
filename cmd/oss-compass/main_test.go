package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunWritesJSONReport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--format", "json", t.TempDir()}, &stdout, &stderr); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	var report struct {
		Total  int    `json:"total"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if report.Total != 8 {
		t.Fatalf("total checks = %d, want 8", report.Total)
	}
	if report.Source != "local" {
		t.Fatalf("source = %q, want local", report.Source)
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
