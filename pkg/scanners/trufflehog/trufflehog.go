package trufflehog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os/exec"

	scannerpkg "github.com/dkadev/sstk/pkg/scanner"
)

type Scanner struct {
	verify bool
}

func (s *Scanner) Name() string {
	return "trufflehog"
}

// SupportsVerification reports whether the scanner can verify credentials
func (s *Scanner) SupportsVerification() bool {
	return true
}

// SetVerify enables or disables credential verification
func (s *Scanner) SetVerify(verify bool) {
	s.verify = verify
}

func (s *Scanner) IsInstalled() bool {
	_, err := exec.LookPath("trufflehog")
	return err == nil
}

// scanArgs returns the trufflehog filesystem arguments for target. TruffleHog
// verifies by default, so verification is explicitly disabled unless enabled:
// --no-verification keeps default scans silent (no calls to credential issuers).
func (s *Scanner) scanArgs(target string) []string {
	args := []string{"filesystem", target, "--json"}
	if !s.verify {
		args = append(args, "--no-verification")
	}
	return args
}

func (s *Scanner) Scan(target string) (*scannerpkg.ScanResult, error) {
	if !s.IsInstalled() {
		return nil, fmt.Errorf("trufflehog is not installed")
	}

	// Execute trufflehog with JSON output
	cmd := exec.Command("trufflehog", s.scanArgs(target)...)
	output, err := cmd.CombinedOutput()

	if err != nil {
		// Trufflehog may return errors even on success
		if len(output) == 0 {
			return nil, fmt.Errorf("trufflehog execution failed: %w", err)
		}
	}

	// Parse trufflehog JSON output (one JSON object per line)
	findings, err := parseTrufflehogOutput(output)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trufflehog output: %w", err)
	}

	return &scannerpkg.ScanResult{
		ScannerName: s.Name(),
		Findings:    findings,
		RawOutput:   output,
	}, nil
}

type trufflehogOutput struct {
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
				Line int    `json:"line"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
	DetectorName      string `json:"DetectorName"`
	Raw               string `json:"Raw"`
	Verified          bool   `json:"Verified"`
	VerificationError string `json:"VerificationError"`
}

// verificationStatus maps a trufflehog result to the shared status vocabulary:
// Verified true -> verified; Verified false without VerificationError ->
// unverified (not attempted, or the issuer rejected the credential);
// Verified false with VerificationError -> unknown (attempted, errored).
func verificationStatus(verified bool, verificationErr string) string {
	switch {
	case verified:
		return scannerpkg.VerificationStatusVerified
	case verificationErr != "":
		return scannerpkg.VerificationStatusUnknown
	default:
		return scannerpkg.VerificationStatusUnverified
	}
}

func parseTrufflehogOutput(data []byte) ([]scannerpkg.Finding, error) {
	if len(data) == 0 {
		return []scannerpkg.Finding{}, nil
	}

	var findings []scannerpkg.Finding

	// Simple line-by-line parsing for NDJSON (newline-delimited JSON)
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				finding := parseTrufflehogLine(data[start:i])
				if finding != nil {
					findings = append(findings, *finding)
				}
			}
			start = i + 1
		}
	}

	// Handle last line if no trailing newline
	if start < len(data) {
		finding := parseTrufflehogLine(data[start:])
		if finding != nil {
			findings = append(findings, *finding)
		}
	}

	return findings, nil
}

// parseTrufflehogLine parses a single line of trufflehog JSON output
// Returns nil if the line is invalid or contains empty/invalid data
func parseTrufflehogLine(line []byte) *scannerpkg.Finding {
	var tf trufflehogOutput
	if err := json.Unmarshal(line, &tf); err != nil {
		return nil
	}

	// Validate that we have actual data (not empty fields)
	if tf.Raw == "" || tf.DetectorName == "" || tf.SourceMetadata.Data.Filesystem.File == "" {
		return nil
	}

	// Create hash for deduplication
	hash := sha256.Sum256([]byte(tf.Raw))

	return &scannerpkg.Finding{
		File:               tf.SourceMetadata.Data.Filesystem.File,
		Line:               tf.SourceMetadata.Data.Filesystem.Line,
		Secret:             tf.Raw,
		SecretHash:         fmt.Sprintf("%x", hash),
		RuleID:             tf.DetectorName,
		Description:        fmt.Sprintf("Detector: %s", tf.DetectorName),
		VerificationStatus: verificationStatus(tf.Verified, tf.VerificationError),
	}
}
