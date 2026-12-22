# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-22

### Added

- `--verify` flag on `sstk scan` (default off): opt-in credential verification through the scanners that support it (trufflehog and titus)
- Verification status (`verified` / `unverified` / `unknown`) on every finding, rendered in text, JSON and CSV output; statuses merge across scanners with precedence `verified` > `unknown` > `unverified`
- `sstk list` shows which scanners support credential verification
- Scan log records whether verification ran and, under `--verify`, how many unique secrets were confirmed active
- Offline, occurrence-level false-positive triage with an extensible classifier registry for HTTP `Etag` and AWS API Gateway request ID headers, HTML SRI `integrity` hashes, and minified JavaScript `default=void` assignments
- Separate text, JSON and CSV triage output under `false_positives/`, including classifier IDs, static reasons, custom-output basename mirroring, valid empty documents, and raw/main/triaged counts in the CLI summary and scan log

### Changed

- **BREAKING**: main result files now omit findings classified as likely false positives; those findings are preserved with triage metadata under `false_positives/` instead of being deleted, and raw scanner outputs remain unchanged
- **BREAKING**: default scans no longer attempt credential verification: trufflehog now runs with `--no-verification` and titus without `--validate` unless `--verify` is passed (verification makes live API calls to the detected credentials' issuers)
- **BREAKING**: the trufflehog finding description no longer carries a `(Verified: ...)` suffix; the structured verification status replaces it

### Fixed

- Deduplication now merges URI-encoded and literal copies of the same secret across scanners, and scanner-reported locations are repaired against file content when possible

## [0.1.2] - 2026-12-20

### Added

- GoReleaser release pipeline: GitHub releases now include prebuilt binaries and archives for Linux, macOS and Windows (amd64/arm64) with checksums

### Changed

- CLI command wiring and scan orchestration moved from `cmd/sstk` into `internal/cli`; the module-root `main.go` is the single entry point (`go run .`, `go build -o sstk .`, `go install .`)

### Removed

- `cmd/sstk` entry point: `go install github.com/dkadev/sstk/cmd/sstk@latest` no longer resolves — use `go install github.com/dkadev/sstk@latest` instead

### Fixed

- `go install github.com/dkadev/sstk@latest` failed with `module github.com/dkadev/sstk@latest ... does not contain package` because the module root contained no Go files; the module root now contains a buildable `main` package

## [0.1.1] - 2026-11-16

### Added

- **titus** scanner as a core wrapper target (https://github.com/praetorian-inc/titus, official successor of noseyparker)

### Changed

- noseyparker is now marked deprecated: it is excluded from default scans and only runs when selected explicitly via `--scanners noseyparker`
- `sstk list` shows a deprecation notice for deprecated scanners

## [0.1.0] - 2026-10-09

### Added

- Unified CLI wrapping gitleaks, trufflehog, noseyparker, and detect-secrets
- `sstk scan` command with result aggregation across scanners
- Automatic deduplication of findings with `--dedupe-by value|location` strategies
- Scanner attribution showing which scanner(s) found each secret
- Output formats: text (default), JSON, CSV, and `--all-formats`
- Secret masking by default in text/CSV output, with `--show-secrets` to reveal (private keys always redacted)
- Timestamped output directories with scan logs and raw scanner output preservation
- `sstk list` command showing installed/missing scanners

[0.2.0]: https://github.com/dkadev/sstk/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/dkadev/sstk/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/dkadev/sstk/releases/tag/v0.1.1
[0.1.0]: https://github.com/dkadev/sstk/releases/tag/v0.1.0
