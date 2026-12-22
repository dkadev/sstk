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

// Credential verification statuses reported on findings.
const (
	// VerificationStatusVerified: the credential's issuer confirmed it active
	VerificationStatusVerified = "verified"
	// VerificationStatusUnverified: not confirmed - verification was not
	// attempted, or the issuer rejected the credential
	VerificationStatusUnverified = "unverified"
	// VerificationStatusUnknown: verification was attempted but failed
	// with an error (e.g. a network failure)
	VerificationStatusUnknown = "unknown"
)

// VerifyingScanner is implemented by scanners that can verify detected
// credentials against their issuing APIs. Verification is off by default
// and enabled by the CLI via SetVerify when the user passes --verify.
type VerifyingScanner interface {
	Scanner

	// SupportsVerification reports whether the scanner can verify credentials
	SupportsVerification() bool

	// SetVerify enables or disables credential verification
	SetVerify(bool)
}

// ScanResult represents the results from a scanner
type ScanResult struct {
	ScannerName string
	Findings    []Finding
	RawOutput   []byte // Original output from the scanner
	Error       error
}

type TriageDecision struct {
	ClassifierID string
	Reason       string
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
	Match       string           `json:"-"`
	Triage      []TriageDecision `json:"Triage,omitempty"`
	// VerificationStatus is one of the VerificationStatus* constants;
	// empty is treated as unverified
	VerificationStatus string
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
