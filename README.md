<p align="center">
  <img src="assets/logo.svg" alt="sstk - Secret Scanner Tool Kit" width="560">
</p>

# sstk - Secret Scanner Tool Kit

A unified CLI tool that integrates multiple secret scanning tools into a single interface for easier security auditing.

## 🚀 Features

sstk wraps multiple popular secret scanning tools and provides:
- Unified command-line interface
- Result aggregation across scanners
- Automatic deduplication of findings
- Multiple output formats (text, JSON, CSV)
- Scanner attribution (shows which scanner(s) found each secret)
- Organized output with timestamped directories
- Automatic log generation with scan statistics
- Raw scanner output preservation
- Offline triage that separates likely false positives from actionable findings

## 👁️ Scanners

The following open-source secret scanners are supported:

- [**gitleaks**](https://github.com/gitleaks/gitleaks)
- [**trufflehog**](https://github.com/trufflesecurity/trufflehog)
- [**detect-secrets**](https://github.com/Yelp/detect-secrets)
- [**noseyparker**](https://github.com/praetorian-inc/noseyparker)
- [**titus**](https://github.com/praetorian-inc/titus)

## 📦 Installation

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

## 🔧 Usage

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

### 📊 Output Management

sstk automatically organizes all output files in timestamped directories:

```
output/
└── sstk_20260126_232847/
    ├── scan.log                    # Always generated - summary and  statistics
    ├── results.*                # Main results
    ├── false_positives/
    │   └── results.*            # Likely false positives with triage reasons
    └── raw_outputs/                # Original scanner outputs
        ├── gitleaks_output.json
        └── trufflehog_output.json
```

Main result files omit findings classified as likely false positives. Triaged findings are preserved separately rather than deleted, and raw scanner outputs remain byte-identical.

### Output Formats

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
This generates `results.text`, `results.json`, and `results.csv` in the output directory, plus corresponding files under `false_positives/`.

**Custom output filename:**
```bash
sstk scan /path/to/repo --format json --output my_results.json
```

The main output is `my_results.json`; triaged output is written to `false_positives/my_results.json`, preserving the custom basename and extension.

**Custom output base directory:**
```bash
sstk scan /path/to/repo --output-dir /my/custom/path
```

**Show raw (unmasked) secret values in text and CSV:**
```bash
sstk scan /path/to/repo --show-secrets
```
Secrets are masked by default in text and CSV for safe sharing; JSON always carries the raw value. Private key material is always redacted, even with `--show-secrets`.

**Select Specific Scanners**

Run specific scanners only:

```bash
sstk scan /path/to/repo --scanners gitleaks,trufflehog
```

### 🕵🏻‍♂️ Offline False-Positive Triage

Before deduplication, sstk evaluates each finding against its local source context. This triage is offline and uses an extensible classifier registry; it does not change scanner detection rules or raw scanner output. The initial classifiers cover:

- `Etag` HTTP headers containing quoted, unquoted, or weak 32-character hexadecimal content hashes.
- `X-Amz-Apigw-Id` HTTP headers containing the supported 28-character AWS API Gateway request ID shape.
- SHA-256, SHA-384, and SHA-512 SRI hashes in HTML `script` or `link` `integrity` attributes, with canonical base64 and the expected digest length.
- Gitleaks `generic-api-key` findings whose preserved match is a minified `<identifier>.default=void` or `void 0` assignment with valid token boundaries.

Classifiers require exact value and context matches; entropy or value shape alone is not enough. Findings are classified as **likely false positives**, not proven harmless. Verified findings, missing or unreadable evidence, binary or files over 1 MiB, ambiguous locations, and classifier errors remain in the main output. Source reads are confined to regular files within the scan target.

Triaged files are always written, even when no findings match. Empty JSON contains an empty `Findings` array, empty CSV contains its header, and empty text contains zero-count summaries. Text, JSON, and CSV triage output include stable classifier IDs and static reasons; metadata is redacted if it contains the finding's secret. Treat triaged files with the same care as main results because JSON still carries raw finding values.

Triage occurs per occurrence before each output partition is deduplicated, so the same value can appear in both outputs when one occurrence is harmless and another is a credential location. The CLI summary and `scan.log` report raw, main, and triaged finding counts, unique counts per partition, classifier counts, and triage warnings.

### 🔄 Deduplication Strategy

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

### ✅ Credential Verification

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

Offline triage does not change verification scheduling: scanner verification still runs before triage, so `--verify` can make live issuer calls for values that are later classified as likely false positives. A verified finding always remains in the main output even if its context matches a classifier.

## 📝 License

See LICENSE file for details.

## 🤝 Contributing

Contributions are welcome! Feel free to open issues or pull requests.

## ⚠️ Disclaimer

This tool is for authorized security testing only. Always ensure you have permission before scanning any systems or repositories.