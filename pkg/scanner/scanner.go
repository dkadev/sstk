package scanner

import (
	"net/url"
	"strings"
)

// RedactedSecret is the placeholder used when the raw secret value must
// not be exposed (e.g. private key material)
const RedactedSecret = "[REDACTED]"

// Scanner defines the interface for secret scanning tools.
type Scanner interface {
	// Name returns the scanner's name
	Name() string

	// Scan executes the scanner against the specified target
	Scan(target string) (*ScanResult, error)

	// IsInstalled checks if the scanner binary is available
	IsInstalled() bool
}

// DeprecatedScanner is implemented by scanners that are kept for backwards
// compatibility but are superseded by another tool. Deprecated scanners are
// excluded from the default scan set and only run when selected explicitly
// via the --scanners flag.
type DeprecatedScanner interface {
	Scanner

	// DeprecationNotice returns a short explanation shown in `sstk list`
	DeprecationNotice() string
}

// ScanResult represents the results from a scanner
type ScanResult struct {
	ScannerName string
	Findings    []Finding
	RawOutput   []byte // Original output from the scanner
	Error       error
}

// Finding represents a single secret found by a scanner
type Finding struct {
	File        string
	Line        int
	Secret      string
	SecretHash  string // For deduplication
	RuleID      string
	Description string
	StartColumn int
	EndColumn   int
}

// NormalizeSecret returns the deduplication form of a reported secret value:
// URI-shaped values (containing "://") are returned percent-decoded when the
// escapes decode cleanly and the decoded form differs (url.PathUnescape, so
// "P%40ss" becomes "P@ss"); every other value is returned unchanged. Non-URI
// values, values with invalid escape sequences (e.g. "%zz"), values that
// decode to themselves, and the empty value are all returned as-is, so
// equivalent URI encodings normalize to the same string while everything else
// keeps byte-identical comparison semantics.
func NormalizeSecret(value string) string {
	if value == "" || !strings.Contains(value, "://") {
		return value
	}
	decoded, err := url.PathUnescape(value)
	if err != nil || decoded == value {
		return value
	}
	return decoded
}
