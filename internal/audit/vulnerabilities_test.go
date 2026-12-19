package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExactOSVVersion(t *testing.T) {
	tests := []struct {
		name          string
		dependency    Dependency
		wantEcosystem string
		wantVersion   string
		wantOK        bool
	}{
		{
			name: "Go exact version",
			dependency: Dependency{
				Ecosystem: "go", Requirement: "v1.23.0", Name: "example.com/test",
			},
			wantEcosystem: "Go", wantVersion: "1.23.0", wantOK: true,
		},
		{
			name: "npm exact version",
			dependency: Dependency{
				Ecosystem: "npm", Requirement: "1.2.3", Name: "example",
			},
			wantEcosystem: "npm", wantVersion: "1.2.3", wantOK: true,
		},
		{
			name: "Python exact version",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "==2.31.0", Name: "requests",
			},
			wantEcosystem: "PyPI", wantVersion: "2.31.0", wantOK: true,
		},
		{
			name: "Python exact equality",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "==1.0", Name: "requests",
			},
			wantEcosystem: "PyPI", wantVersion: "1.0", wantOK: true,
		},
		{
			name: "Python arbitrary equality",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "===2.31.0", Name: "requests",
			},
			wantEcosystem: "PyPI", wantVersion: "2.31.0", wantOK: true,
		},
		{
			name: "Python malformed equality",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "====1.0", Name: "requests",
			},
			wantOK: false,
		},
		{
			name: "Go version range",
			dependency: Dependency{
				Ecosystem: "go", Requirement: ">=1.23.0", Name: "example.com/test",
			},
			wantOK: false,
		},
		{
			name: "npm version range",
			dependency: Dependency{
				Ecosystem: "npm", Requirement: "^1.2.3", Name: "example",
			},
			wantOK: false,
		},
		{
			name: "Python version range",
			dependency: Dependency{
				Ecosystem: "python", Requirement: ">=2.0", Name: "requests",
			},
			wantOK: false,
		},
		{
			name: "Python invalid version",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "==not-a-version", Name: "requests",
			},
			wantOK: false,
		},
		{
			name: "Python wildcard version",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "==1.2.*", Name: "requests",
			},
			wantOK: false,
		},
		{
			name: "Python release candidate",
			dependency: Dependency{
				Ecosystem: "python", Requirement: "==1.0rc1", Name: "requests",
			},
			wantEcosystem: "PyPI", wantVersion: "1.0rc1", wantOK: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ecosystem, version, ok := exactOSVVersion(tt.dependency)

			if ok != tt.wantOK {
				t.Fatalf("exactOSVVersion() ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if ecosystem != tt.wantEcosystem {
				t.Errorf("ecosystem = %q, want %q", ecosystem, tt.wantEcosystem)
			}
			if version != tt.wantVersion {
				t.Errorf("version = %q, want %q", version, tt.wantVersion)
			}
		})
	}
}

func TestScanVulnerabilitiesCleanResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: len(dependencies), Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "complete" {
		t.Errorf("status = %q, want complete; warnings: %v", report.Status, report.Warnings)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}
}

func TestScanVulnerabilitiesFinding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-1234"}]}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-test-1234":
			_, _ = w.Write([]byte(`{
				"id":"GHSA-test-1234",
				"aliases":["CVE-2026-12345"],
				"summary":"Test vulnerability",
				"severity":[{"type":"CVSS_V3","score":"8.1"}],
				"affected":[{
					"package":{"ecosystem":"Go","name":"example.com/test"},
					"ranges":[{
						"type":"ECOSYSTEM",
						"events":[{"introduced":"0"},{"fixed":"1.23.1"}]
					}]
				}]
			}`))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: len(dependencies), Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "complete" {
		t.Errorf("status = %q, want complete; warnings: %v", report.Status, report.Warnings)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(report.Findings))
	}
	if report.Findings[0].ID != "GHSA-test-1234" {
		t.Errorf("finding ID = %q, want GHSA-test-1234", report.Findings[0].ID)
	}
	if report.Findings[0].Summary != "Test vulnerability" {
		t.Errorf("summary = %q, want Test vulnerability", report.Findings[0].Summary)
	}
	if len(report.Findings[0].Severity) != 1 {
		t.Fatalf("severity count = %d, want 1", len(report.Findings[0].Severity))
	}
	if report.Findings[0].Severity[0].Type != "CVSS_V3" {
		t.Errorf("severity type = %q, want CVSS_V3", report.Findings[0].Severity[0].Type)
	}
	if report.Findings[0].Severity[0].Score != "8.1" {
		t.Errorf("severity score = %q, want 8.1", report.Findings[0].Severity[0].Score)
	}
	if len(report.Findings[0].FixedVersions) != 1 {
		t.Fatalf("fixed versions = %v, want [1.23.1]", report.Findings[0].FixedVersions)
	}
	if report.Findings[0].FixedVersions[0] != "1.23.1" {
		t.Errorf("fixed version = %q, want 1.23.1", report.Findings[0].FixedVersions[0])
	}
}

func TestScanVulnerabilitiesBatchError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "OSV unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if len(report.Warnings) == 0 {
		t.Error("expected warning for batch failure")
	}
	if report.Scanned != 0 {
		t.Errorf("scanned = %d, want 0", report.Scanned)
	}
}

func TestScanVulnerabilitiesDetailError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch" {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-1234"}]}]}`))
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-test-1234" {
			http.Error(w, "Advisory unavailable", http.StatusInternalServerError)
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}
	if len(report.Warnings) == 0 {
		t.Error("expected warning for advisory detail failure")
	}
}

func TestScanVulnerabilitiesPagination(t *testing.T) {
	requests := make(map[string]int)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return
		}

		var request struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version   string `json:"version"`
				PageToken string `json:"page_token"`
			} `json:"queries"`
		}

		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}

		if len(request.Queries) != 2 {
			t.Errorf("query count = %d, want 2", len(request.Queries))
			return
		}

		results := make([]map[string]any, 0, len(request.Queries))

		for _, query := range request.Queries {
			if query.Package.Name != "lodash" {
				t.Errorf("package name = %q, want lodash", query.Package.Name)
			}
			if query.Package.Ecosystem != "npm" {
				t.Errorf("ecosystem = %q, want npm", query.Package.Ecosystem)
			}

			key := query.Package.Name + "@" + query.Version
			requests[key]++

			switch {
			case query.Version == "4.17.20" && query.PageToken == "":
				results = append(results, map[string]any{
					"next_page_token": "token-A",
				})

			case query.Version == "4.18.0" && query.PageToken == "":
				results = append(results, map[string]any{
					"next_page_token": "token-B",
				})

			case query.Version == "4.17.20" && query.PageToken == "token-A":
				results = append(results, map[string]any{
					"vulns": []any{},
				})

			case query.Version == "4.18.0" && query.PageToken == "token-B":
				results = append(results, map[string]any{
					"vulns": []any{},
				})

			default:
				t.Errorf(
					"unexpected query: version=%q page_token=%q",
					query.Version,
					query.PageToken,
				)
				results = append(results, map[string]any{})
			}
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"results": results,
		}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{
		{
			Ecosystem:   "npm",
			Name:        "lodash",
			Requirement: "4.17.20",
		},
		{
			Ecosystem:   "npm",
			Name:        "lodash",
			Requirement: "4.18.0",
		},
	}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: len(dependencies), Items: dependencies},
		server.Client(), server.URL,
	)

	if requests["lodash@4.17.20"] != 2 {
		t.Errorf("requests for lodash@4.17.20 = %d, want 2", requests["lodash@4.17.20"])
	}
	if requests["lodash@4.18.0"] != 2 {
		t.Errorf("requests for lodash@4.18.0 = %d, want 2", requests["lodash@4.18.0"])
	}
	if report.Status != "complete" {
		t.Errorf("status = %q, want complete; warnings: %v", report.Status, report.Warnings)
	}
	if report.Scanned != 2 {
		t.Errorf("scanned = %d, want 2", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}
	if len(report.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", report.Warnings)
	}
}

func TestScanVulnerabilitiesMissingAdvisoryID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{}]}]}`))
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "without an advisory ID") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected warning about missing advisory ID, got %v", report.Warnings)
	}
}

func TestScanVulnerabilitiesAdvisoryIDMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-expected-1234"}]}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-expected-1234":
			_, _ = w.Write([]byte(`{"id":"GHSA-different-5678","summary":"Unexpected advisory"}`))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "ID mismatch") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected advisory ID mismatch warning, got %v", report.Warnings)
	}
}

func TestScanVulnerabilitiesEmptyDetailID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-expected-1234"}]}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-expected-1234":
			_, _ = w.Write([]byte(`{"id":"","summary":"Advisory without ID"}`))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem: "go", Name: "example.com/test", Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(), server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "ID mismatch") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected empty advisory ID warning, got %v", report.Warnings)
	}
}

func TestScanVulnerabilitiesOversizedBatchResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat("x", maxOSVResponse+1)))
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem:   "go",
		Name:        "example.com/test",
		Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(),
		server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 0 {
		t.Errorf("scanned = %d, want 0", report.Scanned)
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "4 MiB safety limit") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected response size warning, got %v", report.Warnings)
	}
}

func TestScanVulnerabilitiesOversizedDetailResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-1234"}]}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-test-1234":
			_, _ = w.Write([]byte(strings.Repeat("x", maxOSVResponse+1)))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem:   "go",
		Name:        "example.com/test",
		Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(),
		server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}
	if len(report.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(report.Findings))
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "4 MiB safety limit") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected advisory size warning, got %v", report.Warnings)
	}
}

func TestScanVulnerabilitiesCancelledContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request should not reach server with cancelled context")
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	dependencies := []Dependency{{
		Ecosystem:   "go",
		Name:        "example.com/test",
		Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		ctx,
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(),
		server.URL,
	)

	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 0 {
		t.Errorf("scanned = %d, want 0", report.Scanned)
	}
	if len(report.Warnings) == 0 {
		t.Error("expected warning for cancelled request")
	}
}

// Test repeated pagination tokens to ensure the scanner stops safely.
func TestScanVulnerabilitiesRepeatedPaginationToken(t *testing.T) {
	requestCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++

		var request osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}

		expectedToken := ""
		if requestCount > 1 {
			expectedToken = "repeat-token"
		}
		if request.Queries[0].PageToken != expectedToken {
			t.Errorf("page token = %q, want %q",
				request.Queries[0].PageToken, expectedToken)
		}

		response := osvBatchResponse{
			Results: []osvQueryResult{
				{NextPageToken: "repeat-token"},
			},
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem:   "go",
		Name:        "example.com/test",
		Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(),
		server.URL,
	)

	if requestCount != 2 {
		t.Errorf("request count = %d, want 2", requestCount)
	}
	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "repeated pagination token") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected repeated pagination token warning, got %v", report.Warnings)
	}
}

// Test the maximum pagination safety limit.
func TestScanVulnerabilitiesPaginationSafetyLimit(t *testing.T) {
	requestCount := 0
	lastToken := ""

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++

		var request osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}

		if request.Queries[0].PageToken != lastToken {
			t.Errorf("page token = %q, want %q",
				request.Queries[0].PageToken, lastToken)
		}

		nextToken := "token-" + strings.Repeat("x", requestCount)
		lastToken = nextToken

		response := osvBatchResponse{
			Results: []osvQueryResult{
				{NextPageToken: nextToken},
			},
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	defer server.Close()

	dependencies := []Dependency{{
		Ecosystem:   "go",
		Name:        "example.com/test",
		Requirement: "v1.23.0",
	}}

	report := scanVulnerabilitiesWithClient(
		context.Background(),
		DependencyReport{Total: 1, Items: dependencies},
		server.Client(),
		server.URL,
	)

	if requestCount != maxOSVPages {
		t.Errorf("request count = %d, want %d", requestCount, maxOSVPages)
	}
	if report.Status != "partial" {
		t.Errorf("status = %q, want partial", report.Status)
	}
	if report.Scanned != 1 {
		t.Errorf("scanned = %d, want 1", report.Scanned)
	}

	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "safety limit") {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Errorf("expected pagination safety limit warning, got %v", report.Warnings)
	}
}
