# Contributing to OSS Compass

Thank you for considering a contribution. This project is at an early stage, so focused bug reports, clear documentation improvements, and small, tested changes are especially useful.

## Before opening a change

1. Search existing issues and pull requests to avoid duplicate work.
2. For a substantial change, open an issue first to discuss the problem and proposed approach.
3. Keep changes focused. Avoid introducing dependencies unless the standard library is not a reasonable option.

## Development setup

- Install Go 1.23 or later.
- Clone the repository and work on a feature branch.
- Run `gofmt -w ./cmd ./internal` before committing.
- Run `go test -race ./...` and `go vet ./...`.

## Pull requests

- Explain the problem and why the change is useful.
- Include tests for new behavior and regression fixes.
- Update the README when user-visible behavior or command-line options change.
- Keep unrelated formatting or refactoring out of the pull request.
- Be respectful and constructive in review discussions.

By submitting a contribution, you agree that it may be distributed under the project's MIT License.
