# OSS Compass

[![CI](https://github.com/mehalil/oss-compass/actions/workflows/ci.yml/badge.svg)](https://github.com/mehalil/oss-compass/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mehalil/oss-compass.svg)](https://pkg.go.dev/github.com/mehalil/oss-compass)

OSS Compass is a read-only command-line tool for checking common open-source repository files and development practices. It can inspect a local directory or a public GitHub repository.

It checks for a README, license file, contribution guidelines, code of conduct, security policy, `.gitignore`, a GitHub Actions workflow, and recognizable test files. It does not execute repository code or modify inspected files.

## Requirements

- Go 1.23 or later
- No third-party Go dependencies

## Quick start

### Analyze a local directory

```sh
go run ./cmd/oss-compass .
go run ./cmd/oss-compass /path/to/project
```

### Analyze a public GitHub repository

Pass the repository's HTTPS URL. The repository is not cloned; OSS Compass reads repository metadata and the Git tree through GitHub's read-only REST API.

```sh
go run ./cmd/oss-compass https://github.com/owner/repository
```

A `.git` suffix is also accepted:

```sh
go run ./cmd/oss-compass https://github.com/owner/repository.git
```

Only public repositories on `github.com` are supported by remote analysis. Private repositories, GitHub Enterprise hosts, and URLs pointing to a file, branch page, or pull request are not supported in this release.

### JSON output

Use the same target with `--format json`:

```sh
go run ./cmd/oss-compass --format json https://github.com/owner/repository
```

The JSON report includes `source` (`local` or `github`) and, for remote reports, `default_branch`.

## Checks

| Check | What OSS Compass looks for |
| --- | --- |
| `readme` | A root README file |
| `license` | A root license or COPYING file |
| `contributing` | Contribution guidelines in the repository root |
| `code-of-conduct` | A code of conduct in the repository root |
| `security-policy` | `SECURITY.md` in the root or `.github/` |
| `gitignore` | A root `.gitignore` file |
| `ci-workflow` | At least one `.yml` or `.yaml` file in `.github/workflows/` |
| `tests` | Recognizable test-file names or files inside `tests/` / `__tests__/` directories |

The completeness percentage is the share of these checklist items that are present. It is not a security score, certification, or judgment of code quality. A passing file-presence check does not mean that the file is accurate, complete, or effective. The license check does not verify whether a license is OSI-approved, and the test check does not execute or validate tests.

## GitHub API behavior and limits

Remote analysis uses unauthenticated read-only requests by default. GitHub currently allows 60 unauthenticated REST API requests per hour per originating IP address. Set `GITHUB_TOKEN` or `GH_TOKEN` to an appropriately scoped token if authenticated API access is needed; do not commit tokens to the repository.

The remote analyzer requests the repository metadata and a recursive Git tree. GitHub may truncate very large recursive trees (documented limit: 100,000 entries or 7 MB). OSS Compass stops with an explicit error when GitHub reports a truncated tree rather than returning a potentially misleading incomplete score.

## Development

```sh
gofmt -w ./cmd ./internal
go test ./...
go vet ./...
go build ./cmd/oss-compass
```

To run the race detector, use a platform with Go's CGo prerequisites installed:

```sh
go test -race ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## Current scope and limitations

OSS Compass is an early-stage checklist tool. It does not parse license identifiers, evaluate dependency risk, inspect workflow contents, run tests in the target repository, assess vulnerability exposure, or authenticate to private repositories. Remote checks only inspect paths in the default branch's Git tree.

## License

OSS Compass is distributed under the [MIT License](LICENSE).
