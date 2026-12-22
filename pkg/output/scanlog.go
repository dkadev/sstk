package output

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/scanner"
	"github.com/dkadev/sstk/pkg/triage"
)

// WriteCSV renders the aggregated result as CSV, suitable for
// spreadsheets and data ingestion
func WriteCSV(w io.Writer, result *aggregator.AggregatedResult, showSecrets bool) error {
	return writeCSV(w, result, showSecrets, false)
}

func WriteTriageCSV(w io.Writer, result *aggregator.AggregatedResult, showSecrets bool) error {
	return writeCSV(w, result, showSecrets, true)
}

func writeCSV(w io.Writer, result *aggregator.AggregatedResult, showSecrets, triaged bool) error {
	if result == nil {
		return fmt.Errorf("no result to write")
	}

	cw := csv.NewWriter(w)

	header := []string{"File", "Line", "RuleID", "Description", "Secret", "Found By", "Verified", "Occurrences"}
	if triaged {
		header = append(header, "Triage Classifiers", "Triage Reasons")
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, f := range sortedFindings(result.Findings) {
		var occurrences string
		if len(f.Occurrences) > 1 {
			parts := make([]string, len(f.Occurrences))
			for i, o := range f.Occurrences {
				parts[i] = fmt.Sprintf("%s:%d", o.File, o.Line)
			}
			occurrences = strings.Join(parts, "; ")
		}

		secret := maskSecret(f.Secret)
		if showSecrets {
			secret = f.Secret
		}
		record := []string{
			f.File,
			fmt.Sprintf("%d", f.Line),
			f.RuleID,
			f.Description,
			secret,
			strings.Join(f.FoundBy, "; "),
			verifiedLabel(f.VerificationStatus),
			occurrences,
		}
		if triaged {
			classifiers, reasons := triageMetadata(f)
			record = append(record, classifiers, reasons)
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}

// WriteScanLog renders the summary statistics log generated with every scan.
// verify records whether credential verification was enabled (--verify).
func WriteScanLog(w io.Writer, timestamp time.Time, target string, scanners []string, verify bool, result *aggregator.AggregatedResult) error {
	return writeScanLog(w, timestamp, target, scanners, verify, result, nil)
}

func WriteScanLogWithTriage(w io.Writer, timestamp time.Time, target string, scanners []string, verify bool, result *aggregator.AggregatedResult, summary *triage.Summary) error {
	return writeScanLog(w, timestamp, target, scanners, verify, result, summary)
}

func writeScanLog(w io.Writer, timestamp time.Time, target string, scanners []string, verify bool, result *aggregator.AggregatedResult, summary *triage.Summary) error {
	if result == nil {
		return fmt.Errorf("no result to write")
	}

	var b strings.Builder

	mode := "disabled"
	if verify {
		mode = "enabled"
	}

	fmt.Fprintf(&b, "=== SSTK Scan Log ===\n")
	fmt.Fprintf(&b, "Timestamp: %s\n", timestamp.Format(time.RFC3339))
	fmt.Fprintf(&b, "Target: %s\n", target)
	fmt.Fprintf(&b, "Verification: %s\n", mode)

	fmt.Fprintf(&b, "\nScanners Used:\n")
	for _, name := range scanners {
		fmt.Fprintf(&b, "  - %s\n", name)
	}

	fmt.Fprintf(&b, "\n=== Summary Statistics ===\n")
	fmt.Fprintf(&b, "Total Findings: %d\n", result.TotalFindings)
	fmt.Fprintf(&b, "Unique Secrets: %d\n", result.UniqueSecrets)

	if verify {
		verified := 0
		for _, f := range result.Findings {
			if f.VerificationStatus == scanner.VerificationStatusVerified {
				verified++
			}
		}
		fmt.Fprintf(&b, "Verified: %d of %d unique secret(s)\n", verified, result.UniqueSecrets)
	}

	if summary != nil {
		fmt.Fprintf(&b, "\n=== Offline Triage ===\n")
		fmt.Fprintf(&b, "Raw Findings: %d\n", summary.RawFindings)
		fmt.Fprintf(&b, "Main Findings: %d\n", summary.MainFindings)
		fmt.Fprintf(&b, "Likely False Positive Findings: %d\n", summary.TriagedFindings)
		fmt.Fprintf(&b, "Main Unique Secrets: %d\n", summary.MainUniqueSecrets)
		fmt.Fprintf(&b, "Likely False Positive Unique Secrets: %d\n", summary.TriagedUniqueSecrets)
		fmt.Fprintf(&b, "Triage Warnings: %d\n", summary.Warnings)
		fmt.Fprintf(&b, "Classifier Counts:\n")
		for _, classifierID := range sortedKeys(summary.ClassifierCounts) {
			fmt.Fprintf(&b, "  %s: %d\n", classifierID, summary.ClassifierCounts[classifierID])
		}
	}

	fmt.Fprintf(&b, "\nFindings by Scanner:\n")
	for _, name := range sortedKeys(result.ScannerStats) {
		fmt.Fprintf(&b, "  %s: %d\n", name, result.ScannerStats[name])
	}

	if result.UniqueSecrets > 0 {
		fmt.Fprintf(&b, "\nWARNING: %d unique secret(s) detected!\n", result.UniqueSecrets)
	}

	_, err := io.WriteString(w, b.String())
	return err
}
