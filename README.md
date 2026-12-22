<p align="center">
  <img src="assets/logo.svg" alt="sstk - Secret Scanner Tool Kit" width="560">
</p>

# sstk - Secret Scanner Tool Kit

A unified CLI tool that integrates multiple secret scanning tools into a single interface for easier security auditing.

## Overview

sstk wraps multiple popular secret scanning tools and provides:
- Unified command-line interface
- Result aggregation across scanners
- Automatic deduplication of findings
- Multiple output formats (text, JSON, CSV)
- Scanner attribution (shows which scanner(s) found each secret)
- Organized output with timestamped directories
- Automatic log generation with scan statistics
- Raw scanner output preservation

## Scanners

The following open-source secret scanners are supported:

- [**gitleaks**](https://github.com/gitleaks/gitleaks)
- [**trufflehog**](https://github.com/trufflesecurity/trufflehog)
- [**detect-secrets**](https://github.com/Yelp/detect-secrets)
- [**noseyparker**](https://github.com/praetorian-inc/noseyparker)
- [**titus**](https://github.com/praetorian-inc/titus)

## Installation

### Prerequisites

You must have at least one of the scanners installed. SSTK does not include any secret scanner, it is essentially a wrapper around them.

### Install sstk

```bash
go install github.com/dkadev/sstk@latest
```

Or download a prebuilt archive for your platform from the [releases page](https://github.com/dkadev/sstk/releases/latest) (Linux/macOS: `tar.gz`, Windows: `zip`).

Or build from source:

```bash
git clone https://github.com/dkadev/sstk
cd sstk
go build -o sstk .
```

## Usage

### List Available Scanners

Check which scanners are installed on your system:

```bash
sstk list
```

Deprecated scanners are excluded from default scans and only run when named explicitly in `--scanners`.

### Scan a Directory

Scan with all available scanners:

```bash
sstk scan /path/to/repo
```

### Output Management

sstk automatically organizes all output files in timestamped directories:

```
output/
└── sstk_20260126_232847/
    ├── scan.log                    # Always generated - summary statistics
    ├── results.json                # Aggregated results (format specified)
    └── raw_outputs/                # Original scanner outputs
        ├── gitleaks_output.json
        └── trufflehog_output.json
```

### Output Management

**Text output (default):**
```bash
sstk scan /path/to/repo
```

**JSON output:**
```bash
sstk scan /path/to/repo --format json
```

**CSV output (for spreadsheets/data ingestion):**
```bash
sstk scan /path/to/repo --format csv
```

**Export to all formats at once:**
```bash
sstk scan /path/to/repo --all-formats
```
This generates `results.text`, `results.json`, and `results.csv` in the output directory.

**Custom output filename:**
```bash
sstk scan /path/to/repo --format json --output my_results.json
```

**Custom output base directory:**
```bash
sstk scan /path/to/repo --output-dir /my/custom/path
```

**Show raw (unmasked) secret values in text and CSV:**
```bash
sstk scan /path/to/repo --show-secrets
```
Secrets are masked by default in text and CSV for safe sharing; JSON always carries the raw value. Private key material is always redacted, even with `--show-secrets`.

### Select Specific Scanners

Run specific scanners only:

```bash
sstk scan /path/to/repo --scanners gitleaks,trufflehog
```

### Deduplication Strategy

By default (`--dedupe-by value`), findings with the same secret value are grouped
into a single result that keeps track of every location where the secret appeared
(`Occurrences` in text/JSON/CSV output) — ideal to know what needs rotation and
its blast radius:

```bash
sstk scan /path/to/repo            # default: value
sstk scan /path/to/repo --dedupe-by location
```

With `--dedupe-by location`, every `(secret, file, line)` occurrence is reported
as an independent finding — ideal for remediation checklists.

### Credential Verification

By default sstk makes no verification calls: every finding is reported as
`unverified`. Opt in with `--verify` to have the scanners that support it
check detected credentials against their
issuing APIs:

```bash
sstk scan /path/to/repo --verify
```

Verification makes **live network calls to the credentials' issuers using the
found values** (for example an AWS `GetCallerIdentity` call), so it is disabled
by default: it is slow, and every call is auditable on the issuer's side. Every
finding carries a status:

| Status | Meaning |
|---|---|
| `verified` | the issuer's API confirmed the credential is active |
| `unverified` | not confirmed: verification was not attempted, or the issuer rejected the credential |
| `unknown` | verification was attempted but failed (for example a network error) |

When findings from several scanners dedup into one, statuses merge with
precedence `verified` > `unknown` > `unverified`. The status appears in text,
JSON and CSV output, and the scan log records whether verification ran.
`sstk list` shows which scanners support verification.

## Contributing

Contributions are welcome! Please open a pull request.

## License

MIT License

## Security Note

This tool helps identify secrets in your codebase. Always handle the output carefully and never commit scan results containing actual secrets to version control.
