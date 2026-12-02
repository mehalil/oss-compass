# OSS Compass

[![CI](https://github.com/mehalil/oss-compass/actions/workflows/ci.yml/badge.svg)](https://github.com/mehalil/oss-compass/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mehalil/oss-compass.svg)](https://pkg.go.dev/github.com/mehalil/oss-compass)

OSS Compass is a small, read-only command-line tool that checks a local repository for common open-source project files and development practices.

It currently checks for a README, license file, contribution guidelines, code of conduct, security policy, `.gitignore`, a GitHub Actions workflow, and recognizable test files. It does not execute repository code or modify inspected files.

## Requirements

- Go 1.23 or later
- No third-party Go dependencies

## Quick start

Run the checks from this repository root:

```sh
go run ./cmd/oss-compass .
```

Inspect another directory:

```sh
go run ./cmd/oss-compass /path/to/project
```

Get machine-readable output:

```sh
go run ./cmd/oss-compass --format json /path/to/project
```

Build a local binary:

```sh
go build -o oss-compass ./cmd/oss-compass
./oss-compass --format text .
```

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

The completeness percentage is the share of these checklist items that are present. It is not a security score, a certification, or a judgment of code quality. A passing file-presence check does not mean that a file is accurate, complete, or effective. In particular, the license check does not verify whether a license is OSI-approved.

## Development

```sh
gofmt -w ./cmd ./internal
go test -race ./...
go vet ./...
go build ./cmd/oss-compass
```

The project uses only the Go standard library. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## Current scope and limitations

OSS Compass is an early-stage checklist tool. It does not currently parse license identifiers, evaluate dependency risk, inspect workflow contents, run tests in the target repository, or assess vulnerability exposure. These may be considered as separately documented features in future releases.

## License

OSS Compass is distributed under the [MIT License](LICENSE).
