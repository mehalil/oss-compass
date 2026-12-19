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
		fmt.Fprintln(stderr, "Inspect repository practices and declared dependencies in a local directory or public GitHub repository.")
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

	fmt.Fprintf(w, "\nDependency inventory: %d declarations across %d manifest(s)\n", report.Dependencies.Total, len(report.Dependencies.Manifests))
	if len(report.Dependencies.Manifests) > 0 {
		fmt.Fprintf(w, "Manifests: %s\n", strings.Join(report.Dependencies.Manifests, ", "))
	}
	if len(report.Dependencies.Items) == 0 {
		fmt.Fprintln(w, "No supported dependency declarations found.")
	} else {
		for _, dependency := range report.Dependencies.Items {
			fmt.Fprintf(w, "[%s/%s] %s %s (%s)\n", dependency.Ecosystem, dependency.Scope, dependency.Name, dependency.Requirement, dependency.Manifest)
		}
	}
	for _, warning := range report.Dependencies.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", warning)
	}

	fmt.Fprintf(w, "\nVulnerability scan: %s (%d scanned, %d skipped)\n",
		report.Vulnerabilities.Status,
		report.Vulnerabilities.Scanned,
		report.Vulnerabilities.Skipped,
	)

	if len(report.Vulnerabilities.Findings) == 0 {
		switch report.Vulnerabilities.Status {
		case "not_scanned":
			fmt.Fprintln(w, "No eligible exact dependency versions were available; OSV was not queried.")
		case "partial":
			fmt.Fprintln(w, "No findings returned for the successfully scanned declarations; scan incomplete.")
		default:
			fmt.Fprintln(w, "No vulnerabilities reported by OSV for the scanned declarations.")
		}
	} else {
		for _, finding := range report.Vulnerabilities.Findings {
			fmt.Fprintf(w, "[%s] %s %s %s\n",
				finding.Ecosystem,
				finding.Package,
				finding.Version,
				finding.ID,
			)
			if finding.Summary != "" {
				fmt.Fprintf(w, "       Summary: %s\n", finding.Summary)
			}
			for _, severity := range finding.Severity {
				fmt.Fprintf(w, "       Severity: %s %s\n", severity.Type, severity.Score)
			}
			if len(finding.FixedVersions) > 0 {
				fmt.Fprintf(w, "       Fixed versions: %s\n", strings.Join(finding.FixedVersions, ", "))
			}
		}
	}

	for _, warning := range report.Vulnerabilities.Warnings {
		fmt.Fprintf(w, "Vulnerability warning: %s\n", warning)
	}

	fmt.Fprintln(w, "\nNote: Repository completeness is a file-presence checklist, not a security certification or an assessment of content quality.")
	fmt.Fprintln(w, "Dependency inventory reports declared constraints. Vulnerability checks query OSV using supported exact versions only; version ranges, transitive dependencies, and unsupported declarations are not fully scanned.")

	if report.Source == "github" {
		fmt.Fprintln(w, "Remote analysis reads public repository metadata, its file tree, and supported dependency manifests; it does not clone or execute repository code.")
	}
}
