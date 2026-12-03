# Changelog

## Unreleased (v0.3.0 development)

- Add dependency declaration inventory for Go `go.mod` files.
- Add npm dependency inventory for `package.json` dependency sections.
- Add Python dependency inventory for `requirements*.txt` and PEP 621 project metadata in `pyproject.toml`.
- Include dependency manifests, scopes, declared requirements, and parser warnings in text and JSON reports.
- Read supported dependency manifests from public GitHub repositories without cloning or executing repository code.
- Add manifest size limits and avoid echoing direct Python package reference URLs into reports.

## v0.2.0

- Add read-only analysis of public GitHub repository URLs.
- Detect the remote repository's default branch and inspect its recursive Git tree.
- Add JSON report metadata identifying local and GitHub sources.
- Add tests for GitHub URL validation, API responses, not-found errors, and truncated trees.
- Document public API rate limits and remote analysis limitations.

## v0.1.0

- Add the initial Go command-line repository checklist.
- Add text and JSON report formats.
- Add automated tests and GitHub Actions CI.
