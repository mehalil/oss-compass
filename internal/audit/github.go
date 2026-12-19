package audit

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	githubAPIBase      = "https://api.github.com"
	githubAPIVersion   = "2026-03-10"
	maxGitHubResponse  = 8 << 20 // GitHub documents a 7 MB recursive-tree response limit.
	githubRequestAgent = "oss-compass/0.4"
)

type githubRepository struct {
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
}

type githubTreeResponse struct {
	Truncated bool              `json:"truncated"`
	Tree      []githubTreeEntry `json:"tree"`
}

type githubTreeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

type githubBlobResponse struct {
	Size     int64  `json:"size"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

// IsGitHubURL reports whether target is a URL on github.com. Full URL
// validation is performed by AnalyzeGitHub.
func IsGitHubURL(target string) bool {
	parsed, err := url.Parse(strings.TrimSpace(target))
	return err == nil && strings.EqualFold(parsed.Hostname(), "github.com")
}

// AnalyzeGitHub inspects a public GitHub repository using read-only REST API
// requests. It does not clone the repository or execute repository code.
func AnalyzeGitHub(target string) (Report, error) {
	return analyzeGitHubWithClient(target, &http.Client{Timeout: 20 * time.Second}, githubAPIBase)
}

func analyzeGitHubWithClient(target string, client *http.Client, apiBase string) (Report, error) {
	owner, repository, err := parseGitHubRepositoryURL(target)
	if err != nil {
		return Report{}, err
	}
	if client == nil {
		return Report{}, errors.New("HTTP client is nil")
	}
	apiBase = strings.TrimRight(apiBase, "/")

	var repo githubRepository
	repoPath := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repository)
	if err := getGitHubJSON(client, apiBase+repoPath, &repo); err != nil {
		return Report{}, fmt.Errorf("read GitHub repository metadata: %w", err)
	}
	if strings.TrimSpace(repo.DefaultBranch) == "" {
		return Report{}, errors.New("GitHub repository did not report a default branch")
	}

	var tree githubTreeResponse
	treeURL := apiBase + repoPath + "/git/trees/" + url.PathEscape(repo.DefaultBranch) + "?recursive=1"
	if err := getGitHubJSON(client, treeURL, &tree); err != nil {
		return Report{}, fmt.Errorf("read GitHub repository tree: %w", err)
	}
	if tree.Truncated {
		return Report{}, errors.New("GitHub returned a truncated repository tree; remote analysis stopped to avoid an incomplete report (GitHub's recursive tree limit is 100,000 entries or 7 MB)")
	}

	paths := make([]string, 0, len(tree.Tree))
	manifestContents := make(map[string][]byte)
	manifestWarnings := make([]string, 0)
	for _, entry := range tree.Tree {
		if entry.Type != "blob" {
			continue
		}
		paths = append(paths, entry.Path)
		if !isDependencyManifestPath(entry.Path) {
			continue
		}
		if entry.Size > maxDependencyManifestSize {
			manifestWarnings = append(manifestWarnings, fmt.Sprintf("%s: skipped because it exceeds the 1 MiB manifest limit", entry.Path))
			continue
		}
		if entry.SHA == "" {
			manifestWarnings = append(manifestWarnings, fmt.Sprintf("%s: GitHub did not provide a blob identifier; manifest was skipped", entry.Path))
			continue
		}
		var blob githubBlobResponse
		blobURL := apiBase + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repository) + "/git/blobs/" + url.PathEscape(entry.SHA)
		if err := getGitHubJSON(client, blobURL, &blob); err != nil {
			return Report{}, fmt.Errorf("read dependency manifest %s: %w", entry.Path, err)
		}
		data, err := decodeGitHubBlob(blob)
		if err != nil {
			manifestWarnings = append(manifestWarnings, fmt.Sprintf("%s: %v", entry.Path, err))
			continue
		}
		manifestContents[entry.Path] = data
	}

	canonicalURL := strings.TrimSpace(repo.HTMLURL)
	if canonicalURL == "" {
		canonicalURL = "https://github.com/" + owner + "/" + repository
	}
	report := analyzePaths(canonicalURL, "github", repo.DefaultBranch, paths)
	report.Dependencies = analyzeDependencyContents(manifestContents)
	report.Dependencies.Warnings = append(report.Dependencies.Warnings, manifestWarnings...)
	report.Vulnerabilities = scanVulnerabilities(report.Dependencies)
	return report, nil
}

func decodeGitHubBlob(blob githubBlobResponse) ([]byte, error) {
	if blob.Size > maxDependencyManifestSize {
		return nil, errors.New("manifest exceeds the 1 MiB size limit")
	}
	if !strings.EqualFold(blob.Encoding, "base64") {
		return nil, fmt.Errorf("unsupported GitHub blob encoding %q", blob.Encoding)
	}
	encoded := strings.Join(strings.Fields(blob.Content), "")
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("GitHub returned invalid base64 content")
	}
	if len(data) > maxDependencyManifestSize {
		return nil, errors.New("decoded manifest exceeds the 1 MiB size limit")
	}
	return data, nil
}

func parseGitHubRepositoryURL(target string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return "", "", fmt.Errorf("invalid GitHub URL: %w", err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") || !strings.EqualFold(parsed.Hostname(), "github.com") || parsed.Port() != "" || parsed.User != nil {
		return "", "", errors.New("use a public GitHub HTTPS URL such as https://github.com/owner/repository")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", errors.New("GitHub repository URL must not contain a query string or fragment")
	}

	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" {
		return "", "", errors.New("GitHub URL must point to a repository root, for example https://github.com/owner/repository")
	}
	owner, repository := segments[0], strings.TrimSuffix(segments[1], ".git")
	if !validGitHubPathSegment(owner) || !validGitHubPathSegment(repository) {
		return "", "", errors.New("GitHub URL contains an invalid owner or repository name")
	}
	return owner, repository, nil
}

func validGitHubPathSegment(value string) bool {
	if value == "" || value == "." || value == ".." || strings.Contains(value, "\\") {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func getGitHubJSON(client *http.Client, endpoint string, destination any) error {
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	request.Header.Set("User-Agent", githubRequestAgent)
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub API request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxGitHubResponse+1))
	if err != nil {
		return fmt.Errorf("read GitHub API response: %w", err)
	}
	if len(body) > maxGitHubResponse {
		return errors.New("GitHub API response exceeded the 8 MiB safety limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return githubHTTPError(response, body)
	}
	if err := json.Unmarshal(body, destination); err != nil {
		return fmt.Errorf("decode GitHub API response: %w", err)
	}
	return nil
}

func githubHTTPError(response *http.Response, body []byte) error {
	var payload struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &payload)
	message := strings.TrimSpace(payload.Message)

	switch response.StatusCode {
	case http.StatusNotFound:
		return errors.New("repository was not found or is private; OSS Compass currently supports public GitHub repositories")
	case http.StatusForbidden, http.StatusTooManyRequests:
		if response.Header.Get("X-RateLimit-Remaining") == "0" {
			reset := response.Header.Get("X-RateLimit-Reset")
			if reset != "" {
				return fmt.Errorf("GitHub API rate limit reached; try again after Unix time %s or set GITHUB_TOKEN for authenticated requests", reset)
			}
			return errors.New("GitHub API rate limit reached; try again later or set GITHUB_TOKEN for authenticated requests")
		}
		if message == "" {
			message = "access forbidden or a secondary rate limit was reached"
		}
		return fmt.Errorf("GitHub API rejected the request: %s", message)
	default:
		if message == "" {
			message = http.StatusText(response.StatusCode)
		}
		return fmt.Errorf("GitHub API returned HTTP %d: %s", response.StatusCode, message)
	}
}
