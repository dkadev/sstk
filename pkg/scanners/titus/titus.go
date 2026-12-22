package titus

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"github.com/dkadev/sstk/pkg/scanner"
)

type Scanner struct {
	verify bool
}

func (s *Scanner) Name() string {
	return "titus"
}

// SupportsVerification reports whether the scanner can verify credentials
func (s *Scanner) SupportsVerification() bool {
	return true
}

// SetVerify enables or disables credential validation
func (s *Scanner) SetVerify(verify bool) {
	s.verify = verify
}

func (s *Scanner) IsInstalled() bool {
	_, err := exec.LookPath("titus")
	return err == nil
}

// scanArgs returns the titus scan arguments for target: --validate checks
// detected secrets against their source APIs and is only passed when enabled.
func (s *Scanner) scanArgs(datastore, target string) []string {
	args := []string{"scan", "--output", datastore, target}
	if s.verify {
		args = append(args, "--validate")
	}
	return args
}

func (s *Scanner) Scan(target string) (*scanner.ScanResult, error) {
	if !s.IsInstalled() {
		return nil, fmt.Errorf("titus is not installed")
	}

	// Titus records findings into a datastore; reserve a temporary
	// path but let titus create the datastore itself
	datastore, err := os.MkdirTemp("", "sstk-titus-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary datastore: %w", err)
	}
	if err := os.Remove(datastore); err != nil {
		return nil, fmt.Errorf("failed to reserve temporary datastore path: %w", err)
	}
	defer os.RemoveAll(datastore)

	cmd := exec.Command("titus", s.scanArgs(datastore, target)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("titus scan failed: %w: %s", err, out)
	}

	cmd = exec.Command("titus", "report", "--datastore", datastore, "--format", "json")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	reportData, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("titus report failed: %w: %s", err, stderr.String())
	}

	findings, err := parseTitusOutput(reportData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse titus output: %w", err)
	}

	return &scanner.ScanResult{
		ScannerName: s.Name(),
		Findings:    findings,
		RawOutput:   reportData,
	}, nil
}

type tSourcePoint struct {
	Line   int `json:"Line"`
	Column int `json:"Column"`
}

type tSourceSpan struct {
	Start tSourcePoint `json:"Start"`
	End   tSourcePoint `json:"End"`
}

type tLocation struct {
	Source tSourceSpan `json:"Source"`
}

type tSnippet struct {
	Matching string `json:"Matching"`
}

type tMatch struct {
	RuleName   string             `json:"RuleName"`
	FilePath   string             `json:"file_path"`
	Location   tLocation          `json:"Location"`
	Groups     []string           `json:"Groups"`
	Snippet    tSnippet           `json:"Snippet"`
	Validation *tValidationResult `json:"validation_result"`
}

// tValidationResult is titus' per-match validation outcome, present in
// reports only when titus ran with --validate
type tValidationResult struct {
	Status string `json:"status"`
}

// verificationStatus maps a titus validation_result to the shared status
// vocabulary: valid -> verified; invalid -> unverified (issuer rejected the
// credential); timeout/error -> unknown (attempted, errored); a missing
// validation_result (validation not run) -> unverified.
func verificationStatus(vr *tValidationResult) string {
	if vr == nil {
		return scanner.VerificationStatusUnverified
	}
	switch vr.Status {
	case "valid":
		return scanner.VerificationStatusVerified
	case "invalid":
		return scanner.VerificationStatusUnverified
	default: // "timeout", "error"
		return scanner.VerificationStatusUnknown
	}
}

type tFinding struct {
	RuleID  string   `json:"RuleID"`
	Matches []tMatch `json:"Matches"`
}

func parseTitusOutput(data []byte) ([]scanner.Finding, error) {
	if len(data) == 0 {
		return []scanner.Finding{}, nil
	}

	var tFindings []tFinding
	if err := json.Unmarshal(data, &tFindings); err != nil {
		return nil, err
	}

	findings := []scanner.Finding{}
	for _, tf := range tFindings {
		if len(tf.Matches) == 0 {
			continue
		}
		match := tf.Matches[0]

		// Prefer the captured secret group (base64-encoded) over the raw
		// snippet; both groups and snippet fields are base64-encoded bytes
		secret := match.Snippet.Matching
		if decoded, err := base64.StdEncoding.DecodeString(secret); err == nil && len(decoded) > 0 {
			secret = string(decoded)
		}
		if len(match.Groups) > 0 {
			if decoded, err := base64.StdEncoding.DecodeString(match.Groups[0]); err == nil && len(decoded) > 0 {
				secret = string(decoded)
			}
		}

		hash := sha256.Sum256([]byte(secret))

		findings = append(findings, scanner.Finding{
			File:               match.FilePath,
			Line:               match.Location.Source.Start.Line,
			Secret:             secret,
			SecretHash:         fmt.Sprintf("%x", hash),
			RuleID:             tf.RuleID,
			Description:        match.RuleName,
			StartColumn:        match.Location.Source.Start.Column,
			EndColumn:          match.Location.Source.End.Column,
			VerificationStatus: verificationStatus(match.Validation),
		})
	}

	return findings, nil
}
