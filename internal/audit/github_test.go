package audit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseGitHubRepositoryURL(t *testing.T) {
	cases := []struct {
		name  string
		input string
		owner string
		repo  string
		want  bool
	}{
		{name: "normal", input: "https://github.com/octocat/hello-world", owner: "octocat", repo: "hello-world", want: true},
		{name: "trailing slash", input: "https://github.com/octocat/hello-world/", owner: "octocat", repo: "hello-world", want: true},
		{name: "git suffix", input: "https://github.com/octocat/hello-world.git", owner: "octocat", repo: "hello-world", want: true},
		{name: "http rejected", input: "http://github.com/octocat/hello-world", want: false},
		{name: "custom port rejected", input: "https://github.com:8443/octocat/hello-world", want: false},
		{name: "other host rejected", input: "https://example.com/octocat/hello-world", want: false},
		{name: "file URL rejected", input: "https://github.com/octocat/hello-world/blob/main/README.md", want: false},
		{name: "query rejected", input: "https://github.com/octocat/hello-world?tab=readme", want: false},
		{name: "short form rejected", input: "octocat/hello-world", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			owner, repo, err := parseGitHubRepositoryURL(tc.input)
			if tc.want && err != nil {
				t.Fatalf("parseGitHubRepositoryURL() error = %v", err)
			}
			if !tc.want && err == nil {
				t.Fatal("parseGitHubRepositoryURL() error = nil, want error")
			}
			if tc.want && (owner != tc.owner || repo != tc.repo) {
				t.Fatalf("got %q/%q, want %q/%q", owner, repo, tc.owner, tc.repo)
			}
		})
	}
}

func TestAnalyzeGitHubSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != githubRequestAgent {
			t.Errorf("User-Agent = %q, want %q", r.Header.Get("User-Agent"), githubRequestAgent)
		}
		if r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion {
			t.Errorf("API version = %q, want %q", r.Header.Get("X-GitHub-Api-Version"), githubAPIVersion)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/acme/widget":
			fmt.Fprint(w, `{"full_name":"acme/widget","html_url":"https://github.com/acme/widget","default_branch":"main"}`)
		case "/repos/acme/widget/git/trees/main":
			if r.URL.Query().Get("recursive") != "1" {
				t.Errorf("recursive query = %q, want 1", r.URL.Query().Get("recursive"))
			}
			fmt.Fprint(w, `{"truncated":false,"tree":[
				{"path":"README.md","type":"blob"},
				{"path":"LICENSE","type":"blob"},
				{"path":"CONTRIBUTING.md","type":"blob"},
				{"path":"CODE_OF_CONDUCT.md","type":"blob"},
				{"path":"SECURITY.md","type":"blob"},
				{"path":".gitignore","type":"blob"},
				{"path":".github/workflows/ci.yml","type":"blob"},
				{"path":"internal/audit/audit_test.go","type":"blob"},
				{"path":"internal","type":"tree"}
			]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	report, err := analyzeGitHubWithClient("https://github.com/acme/widget", server.Client(), server.URL)
	if err != nil {
		t.Fatalf("analyzeGitHubWithClient() error = %v", err)
	}
	if report.Source != "github" || report.DefaultBranch != "main" {
		t.Fatalf("source/branch = %q/%q, want github/main", report.Source, report.DefaultBranch)
	}
	if report.Score != 100 || report.Passed != 8 || report.Total != 8 {
		t.Fatalf("report = %d%% (%d/%d), want 100%% (8/8)", report.Score, report.Passed, report.Total)
	}
}

func TestAnalyzeGitHubRejectsTruncatedTree(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/repos/acme/large" {
			fmt.Fprint(w, `{"full_name":"acme/large","html_url":"https://github.com/acme/large","default_branch":"main"}`)
			return
		}
		fmt.Fprint(w, `{"truncated":true,"tree":[]}`)
	}))
	defer server.Close()

	_, err := analyzeGitHubWithClient("https://github.com/acme/large", server.Client(), server.URL)
	if err == nil || !strings.Contains(err.Error(), "truncated repository tree") {
		t.Fatalf("error = %v, want truncated-tree error", err)
	}
}

func TestAnalyzeGitHubNotFound(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	_, err := analyzeGitHubWithClient("https://github.com/acme/missing", server.Client(), server.URL)
	if err == nil || !strings.Contains(err.Error(), "not found or is private") {
		t.Fatalf("error = %v, want repository not-found error", err)
	}
}

func TestIsGitHubURL(t *testing.T) {
	if !IsGitHubURL("https://github.com/octocat/hello-world") {
		t.Fatal("IsGitHubURL() = false, want true")
	}
	if IsGitHubURL("https://example.com/octocat/hello-world") {
		t.Fatal("IsGitHubURL() = true for non-GitHub host, want false")
	}
}
