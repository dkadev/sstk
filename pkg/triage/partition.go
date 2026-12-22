package triage

import "github.com/dkadev/sstk/pkg/scanner"

type Summary struct {
	RawFindings          int
	MainFindings         int
	TriagedFindings      int
	MainUniqueSecrets    int
	TriagedUniqueSecrets int
	ClassifierCounts     map[string]int
	Warnings             int
}

type PartitionedResults struct {
	Main    []*scanner.ScanResult
	Triaged []*scanner.ScanResult
	Summary Summary
}

func (e *Engine) Partition(results []*scanner.ScanResult) PartitionedResults {
	partitioned := PartitionedResults{
		Main:    make([]*scanner.ScanResult, 0, len(results)),
		Triaged: make([]*scanner.ScanResult, 0, len(results)),
		Summary: Summary{ClassifierCounts: make(map[string]int)},
	}
	verified, verifiedUncertain := e.verifiedOccurrenceKeys(results)
	for _, result := range results {
		if result == nil {
			continue
		}
		mainResult := &scanner.ScanResult{
			ScannerName: result.ScannerName,
			RawOutput:   result.RawOutput,
			Error:       result.Error,
			Findings:    make([]scanner.Finding, 0, len(result.Findings)),
		}
		triagedResult := &scanner.ScanResult{
			ScannerName: result.ScannerName,
			RawOutput:   result.RawOutput,
			Error:       result.Error,
			Findings:    make([]scanner.Finding, 0),
		}
		partitioned.Summary.RawFindings += len(result.Findings)
		for _, finding := range result.Findings {
			findingCopy := finding
			findingCopy.Triage = nil
			evaluation := e.evaluate(result.ScannerName, findingCopy, verified, verifiedUncertain)
			if evaluation.Warning {
				partitioned.Summary.Warnings++
			}
			if evaluation.Line > 0 && evaluation.Line != findingCopy.Line {
				findingCopy.Line = evaluation.Line
				if findingCopy.Match != "" {
					findingCopy.StartColumn = evaluation.Span.MatchStart + 1
					findingCopy.EndColumn = evaluation.Span.MatchEnd
				} else {
					findingCopy.StartColumn = evaluation.Span.SecretStart + 1
					findingCopy.EndColumn = evaluation.Span.SecretEnd
				}
			}
			if len(evaluation.Decisions) == 0 {
				mainResult.Findings = append(mainResult.Findings, findingCopy)
				partitioned.Summary.MainFindings++
				continue
			}
			findingCopy.Triage = append([]scanner.TriageDecision(nil), evaluation.Decisions...)
			triagedResult.Findings = append(triagedResult.Findings, findingCopy)
			partitioned.Summary.TriagedFindings++
			for _, decision := range evaluation.Decisions {
				partitioned.Summary.ClassifierCounts[decision.ClassifierID]++
			}
		}
		partitioned.Main = append(partitioned.Main, mainResult)
		partitioned.Triaged = append(partitioned.Triaged, triagedResult)
	}
	return partitioned
}
