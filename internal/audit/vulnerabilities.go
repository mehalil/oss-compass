package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	osvAPIBase      = "https://api.osv.dev"
	osvRequestAgent = "oss-compass/0.4"
	maxOSVResponse  = 4 << 20
	osvBatchSize    = 1000
	maxOSVPages     = 100
)

var (
	exactGoVersion = regexp.MustCompile(
		`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`,
	)
	exactNPMVersion = regexp.MustCompile(
		`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`,
	)
	exactPythonVersion = regexp.MustCompile(`(?i)^(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]*)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[a-z0-9]+(?:[._-][a-z0-9]+)*)?$`)
)

// VulnerabilityReport summarizes OSV checks for exact versions declared
// in supported dependency manifests.
type VulnerabilityReport struct {
	Status   string          `json:"status"`
	Scanned  int             `json:"scanned"`
	Skipped  int             `json:"skipped"`
	Findings []Vulnerability `json:"findings"`
	Warnings []string        `json:"warnings,omitempty"`
}

// Vulnerability describes an OSV advisory matching a declared package version.
type Vulnerability struct {
	ID            string                  `json:"id"`
	Aliases       []string                `json:"aliases,omitempty"`
	Summary       string                  `json:"summary,omitempty"`
	Ecosystem     string                  `json:"ecosystem"`
	Package       string                  `json:"package"`
	Version       string                  `json:"version"`
	Severity      []VulnerabilitySeverity `json:"severity,omitempty"`
	FixedVersions []string                `json:"fixed_versions,omitempty"`
}

// VulnerabilitySeverity preserves the severity type and score supplied by OSV.
type VulnerabilitySeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvBatchResponse struct {
	Results []osvQueryResult `json:"results"`
}

type osvQueryResult struct {
	Vulns         []osvVulnerabilityID `json:"vulns"`
	NextPageToken string               `json:"next_page_token"`
}

type osvVulnerabilityID struct {
	ID string `json:"id"`
}

type osvVulnerabilityResponse struct {
	ID       string                  `json:"id"`
	Aliases  []string                `json:"aliases"`
	Summary  string                  `json:"summary"`
	Affected []osvAffected           `json:"affected"`
	Severity []VulnerabilitySeverity `json:"severity"`
}

type osvAffected struct {
	Package osvPackage `json:"package"`
	Ranges  []struct {
		Events []struct {
			Fixed string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
}

type osvCandidate struct {
	query      osvQuery
	dependency Dependency
}

// osvCandidateKey uniquely identifies a package version query.
func osvCandidateKey(candidate osvCandidate) string {
	return strings.Join([]string{
		candidate.query.Package.Ecosystem,
		candidate.query.Package.Name,
		candidate.query.Version,
	}, "\x00")
}

// scanVulnerabilities uses OSV.dev without making vulnerability lookup
// failures fatal to repository analysis.
func scanVulnerabilities(dependencies DependencyReport) VulnerabilityReport {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	return scanVulnerabilitiesWithClient(ctx, dependencies, &http.Client{
		Timeout: 15 * time.Second,
	}, osvAPIBase)
}

// scanVulnerabilitiesWithClient is separated from the public entry point
// to make API behavior testable with httptest.Server.
func scanVulnerabilitiesWithClient(
	ctx context.Context,
	dependencies DependencyReport,
	client *http.Client,
	apiBase string,
) VulnerabilityReport {
	report := VulnerabilityReport{
		Status:   "not_scanned",
		Findings: make([]Vulnerability, 0),
		Warnings: make([]string, 0),
	}

	if client == nil {
		report.Status = "partial"
		report.Warnings = append(report.Warnings, "OSV scan skipped: HTTP client is nil")
		return report
	}

	candidates := make([]osvCandidate, 0, len(dependencies.Items))

	for _, dependency := range dependencies.Items {
		ecosystem, version, ok := exactOSVVersion(dependency)
		if !ok {
			report.Skipped++
			continue
		}

		candidates = append(candidates, osvCandidate{
			query: osvQuery{
				Package: osvPackage{
					Name:      dependency.Name,
					Ecosystem: ecosystem,
				},
				Version: version,
			},
			dependency: dependency,
		})
	}

	if len(candidates) == 0 {
		if report.Skipped > 0 {
			report.Warnings = append(report.Warnings,
				"dependencies with version ranges or unsupported version syntax were not queried")
			report.Status = "partial"
		}
		return report
	}

	apiBase = strings.TrimRight(apiBase, "/")
	findings := make(map[string]Vulnerability)

	for start := 0; start < len(candidates); start += osvBatchSize {
		end := start + osvBatchSize
		if end > len(candidates) {
			end = len(candidates)
		}

		batch := candidates[start:end]
		pending := append([]osvCandidate(nil), batch...)

		seenTokens := make(map[string]map[string]struct{})
		pageCount := 0

		for len(pending) > 0 {
			pageCount++
			if pageCount > maxOSVPages {
				report.Warnings = append(report.Warnings,
					"OSV pagination stopped after reaching the safety limit")
				break
			}

			queries := make([]osvQuery, 0, len(pending))
			for _, candidate := range pending {
				queries = append(queries, candidate.query)
			}

			results, err := queryOSVBatch(ctx, client, apiBase, queries)
			if err != nil {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("OSV batch query failed: %v", err))
				break
			}

			if len(results) != len(pending) {
				report.Warnings = append(report.Warnings,
					"OSV returned an unexpected number of batch results")
			}

			limit := len(results)
			if limit > len(pending) {
				limit = len(pending)
			}

			nextPending := make([]osvCandidate, 0)

			for index := 0; index < limit; index++ {
				candidate := pending[index]
				result := results[index]

				if pageCount == 1 {
					report.Scanned++
				}

				for _, item := range result.Vulns {
					if strings.TrimSpace(item.ID) == "" {
						report.Warnings = append(report.Warnings,
							fmt.Sprintf("%s: OSV returned a vulnerability without an advisory ID",
								candidate.dependency.Name))
						continue
					}

					detail, err := getOSVVulnerability(ctx, client, apiBase, item.ID)
					if err != nil {
						report.Warnings = append(report.Warnings,
							fmt.Sprintf("could not retrieve OSV advisory %s: %v", item.ID, err))
						continue
					}

					if strings.TrimSpace(detail.ID) == "" || detail.ID != item.ID {
						report.Warnings = append(report.Warnings,
							fmt.Sprintf("OSV advisory ID mismatch: requested %s, received %s",
								item.ID, detail.ID))
						continue
					}

					finding := buildVulnerability(detail, candidate)
					key := finding.ID + "|" + finding.Ecosystem + "|" +
						finding.Package + "|" + finding.Version
					findings[key] = finding
				}

				if result.NextPageToken != "" {
					candidateKey := osvCandidateKey(candidate)

					if seenTokens[candidateKey] == nil {
						seenTokens[candidateKey] = make(map[string]struct{})
					}

					if _, exists := seenTokens[candidateKey][result.NextPageToken]; exists {
						report.Warnings = append(report.Warnings,
							fmt.Sprintf("%s: OSV returned a repeated pagination token",
								candidate.dependency.Name))
						continue
					}

					seenTokens[candidateKey][result.NextPageToken] = struct{}{}
					candidate.query.PageToken = result.NextPageToken
					nextPending = append(nextPending, candidate)
				}
			}

			if len(results) != len(pending) {
				break
			}

			pending = nextPending
		}
	}

	for _, finding := range findings {
		report.Findings = append(report.Findings, finding)
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.ID < b.ID
	})

	sort.Strings(report.Warnings)
	report.Warnings = uniqueStrings(report.Warnings)

	if len(report.Warnings) > 0 || report.Skipped > 0 ||
		report.Scanned < len(candidates) {
		report.Status = "partial"
	} else {
		report.Status = "complete"
	}

	return report
}

func exactOSVVersion(dependency Dependency) (string, string, bool) {
	requirement := strings.TrimSpace(dependency.Requirement)

	switch strings.ToLower(dependency.Ecosystem) {
	case "go":
		if !exactGoVersion.MatchString(requirement) {
			return "", "", false
		}
		return "Go", strings.TrimPrefix(requirement, "v"), true

	case "npm":
		if !exactNPMVersion.MatchString(requirement) {
			return "", "", false
		}
		return "npm", strings.TrimPrefix(requirement, "v"), true

	case "python":
		var version string
		switch {
		case strings.HasPrefix(requirement, "==="):
			version = strings.TrimSpace(requirement[3:])
		case strings.HasPrefix(requirement, "=="):
			version = strings.TrimSpace(requirement[2:])
		default:
			return "", "", false
		}

		if version == "" || strings.Contains(version, "*") ||
			!exactPythonVersion.MatchString(version) {
			return "", "", false
		}
		return "PyPI", version, true

	default:
		return "", "", false
	}
}

func queryOSVBatch(
	ctx context.Context,
	client *http.Client,
	apiBase string,
	queries []osvQuery,
) ([]osvQueryResult, error) {
	payload, err := json.Marshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, fmt.Errorf("encode batch query: %w", err)
	}

	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, apiBase+"/v1/querybatch", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create batch request: %w", err)
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", osvRequestAgent)

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("send batch request: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxOSVResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read batch response: %w", err)
	}
	if len(body) > maxOSVResponse {
		return nil, fmt.Errorf("batch response exceeded the 4 MiB safety limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("OSV returned HTTP %d", response.StatusCode)
	}

	var result osvBatchResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode batch response: %w", err)
	}

	return result.Results, nil
}

func getOSVVulnerability(
	ctx context.Context,
	client *http.Client,
	apiBase, id string,
) (osvVulnerabilityResponse, error) {
	endpoint := apiBase + "/v1/vulns/" + url.PathEscape(id)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return osvVulnerabilityResponse{}, fmt.Errorf("create advisory request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", osvRequestAgent)

	response, err := client.Do(request)
	if err != nil {
		return osvVulnerabilityResponse{}, fmt.Errorf("send advisory request: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxOSVResponse+1))
	if err != nil {
		return osvVulnerabilityResponse{}, fmt.Errorf("read advisory response: %w", err)
	}
	if len(body) > maxOSVResponse {
		return osvVulnerabilityResponse{}, fmt.Errorf("advisory response exceeded the 4 MiB safety limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return osvVulnerabilityResponse{}, fmt.Errorf("OSV returned HTTP %d for advisory %s", response.StatusCode, id)
	}

	var result osvVulnerabilityResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return osvVulnerabilityResponse{}, fmt.Errorf("decode advisory response: %w", err)
	}

	return result, nil
}

func buildVulnerability(
	detail osvVulnerabilityResponse,
	candidate osvCandidate,
) Vulnerability {
	finding := Vulnerability{
		ID:            detail.ID,
		Aliases:       append([]string(nil), detail.Aliases...),
		Summary:       detail.Summary,
		Ecosystem:     candidate.query.Package.Ecosystem,
		Package:       candidate.dependency.Name,
		Version:       candidate.query.Version,
		Severity:      append([]VulnerabilitySeverity(nil), detail.Severity...),
		FixedVersions: make([]string, 0),
	}

	fixed := make(map[string]struct{})
	for _, affected := range detail.Affected {
		if affected.Package.Name != candidate.query.Package.Name ||
			affected.Package.Ecosystem != candidate.query.Package.Ecosystem {
			continue
		}

		for _, versionRange := range affected.Ranges {
			for _, event := range versionRange.Events {
				if version := strings.TrimSpace(event.Fixed); version != "" {
					fixed[version] = struct{}{}
				}
			}
		}
	}

	for version := range fixed {
		finding.FixedVersions = append(finding.FixedVersions, version)
	}

	sort.Strings(finding.FixedVersions)
	sort.Strings(finding.Aliases)

	return finding
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}

	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}

	return result
}
