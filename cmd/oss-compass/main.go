package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mehalil/oss-compass/internal/audit"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("oss-compass", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "text", "output format: text or json")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: oss-compass [--format text|json] [repository-path|github-url]")
		fmt.Fprintln(stderr, "Inspect a local directory or a public GitHub repository.")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 1 {
		return errors.New("expected at most one repository path or GitHub URL")
	}

	target := "."
	if flags.NArg() == 1 {
		target = flags.Arg(0)
	}

	var report audit.Report
	var err error
	if audit.IsGitHubURL(target) {
		report, err = audit.AnalyzeGitHub(target)
	} else {
		report, err = audit.Analyze(target)
	}
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	case "text":
		printText(stdout, report)
		return nil
	default:
		return fmt.Errorf("unsupported format %q (use text or json)", *format)
	}
}

func printText(w io.Writer, report audit.Report) {
	fmt.Fprintf(w, "OSS Compass report for %s\n", report.Target)
	if report.Source == "github" {
		fmt.Fprintf(w, "Source: GitHub API (default branch: %s)\n", report.DefaultBranch)
	} else {
		fmt.Fprintln(w, "Source: local filesystem")
	}
	fmt.Fprintf(w, "Checklist completeness: %d%% (%d/%d checks passed)\n\n", report.Score, report.Passed, report.Total)

	for _, check := range report.Checks {
		status := "FAIL"
		if check.Passed {
			status = "PASS"
		}
		fmt.Fprintf(w, "[%s] %-18s %-6s %s\n", status, check.ID, check.Severity, check.Description)
		if !check.Passed {
			fmt.Fprintf(w, "       Suggested path: %s\n", check.Path)
		}
	}

	fmt.Fprintln(w, "\nNote: This is a file-presence checklist, not a security certification or an assessment of content quality.")
	if report.Source == "github" {
		fmt.Fprintln(w, "Remote analysis reads public repository metadata and its file tree; it does not download or execute repository files.")
	}
}
