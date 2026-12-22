package triage

import (
	"path/filepath"
	"strings"

	"github.com/dkadev/sstk/internal/source"
	"github.com/dkadev/sstk/pkg/scanner"
)

type OccurrenceSpan struct {
	MatchStart  int
	MatchEnd    int
	SecretStart int
	SecretEnd   int
}

type Evidence struct {
	ScannerName string
	Finding     scanner.Finding
	SourcePath  string
	Lines       []string
	Line        int
	LineOffset  int
	LineText    string
	Content     string
	Span        OccurrenceSpan
}

type Classifier interface {
	Classify(Evidence) (scanner.TriageDecision, bool, error)
}

type ClassifierFunc func(Evidence) (scanner.TriageDecision, bool, error)

func (f ClassifierFunc) Classify(evidence Evidence) (scanner.TriageDecision, bool, error) {
	return f(evidence)
}

type Evaluation struct {
	Decisions []scanner.TriageDecision
	Warning   bool
	Line      int
	Span      OccurrenceSpan
}

type occurrenceKey struct {
	path   string
	line   int
	secret string
	start  int
	end    int
}

type Engine struct {
	cache       *source.Cache
	classifiers []Classifier
}

func NewEngine(target string, classifiers []Classifier) *Engine {
	return &Engine{
		cache:       source.NewCache(target, source.DefaultMaxBytes),
		classifiers: append([]Classifier(nil), classifiers...),
	}
}

func (e *Engine) Evaluate(scannerName string, finding scanner.Finding) Evaluation {
	return e.evaluate(scannerName, finding, nil, nil)
}

func (e *Engine) evaluate(scannerName string, finding scanner.Finding, verified map[occurrenceKey]bool, verifiedUncertain map[string]bool) Evaluation {
	evidence, ok, warning := e.evidenceFor(scannerName, finding)
	if !ok {
		return Evaluation{Warning: warning}
	}
	evaluation := Evaluation{Line: evidence.Line, Span: evidence.Span}
	if finding.VerificationStatus == scanner.VerificationStatusVerified {
		return evaluation
	}
	if verifiedUncertain[scanner.NormalizeSecret(finding.Secret)] {
		return evaluation
	}
	if verified[makeOccurrenceKey(evidence.SourcePath, evidence.Line, finding, evidence.Span)] {
		return evaluation
	}

	seen := make(map[scanner.TriageDecision]bool)
	for _, classifier := range e.classifiers {
		if classifier == nil {
			evaluation.Warning = true
			continue
		}
		decision, matched, err := classifier.Classify(evidence)
		if err != nil {
			evaluation.Warning = true
			continue
		}
		if matched && !seen[decision] {
			seen[decision] = true
			evaluation.Decisions = append(evaluation.Decisions, decision)
		}
	}
	if evaluation.Warning {
		evaluation.Decisions = nil
	}
	return evaluation
}

func (e *Engine) verifiedOccurrenceKeys(results []*scanner.ScanResult) (map[occurrenceKey]bool, map[string]bool) {
	verified := make(map[occurrenceKey]bool)
	uncertain := make(map[string]bool)
	for _, result := range results {
		if result == nil {
			continue
		}
		for _, finding := range result.Findings {
			if finding.VerificationStatus != scanner.VerificationStatusVerified {
				continue
			}
			evidence, ok, _ := e.evidenceFor(result.ScannerName, finding)
			if ok {
				verified[makeOccurrenceKey(evidence.SourcePath, evidence.Line, finding, evidence.Span)] = true
				continue
			}
			verified[makeOccurrenceKey(fallbackSourcePath(finding.File), finding.Line, finding, OccurrenceSpan{SecretStart: -1, SecretEnd: -1})] = true
			uncertain[scanner.NormalizeSecret(finding.Secret)] = true
		}
	}
	return verified, uncertain
}

func makeOccurrenceKey(path string, line int, finding scanner.Finding, span OccurrenceSpan) occurrenceKey {
	return occurrenceKey{
		path: filepath.Clean(path), line: line, secret: scanner.NormalizeSecret(finding.Secret),
		start: span.SecretStart, end: span.SecretEnd,
	}
}

func fallbackSourcePath(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Clean(path)
}

func (e *Engine) evidenceFor(scannerName string, finding scanner.Finding) (Evidence, bool, bool) {
	if finding.Secret == "" || finding.Secret == scanner.RedactedSecret {
		return Evidence{}, false, false
	}
	file, ok := e.cache.Load(finding.File)
	if !ok {
		return Evidence{}, false, false
	}

	line := finding.Line
	if line < 1 || line > len(file.Lines) || !strings.Contains(file.Lines[line-1], finding.Secret) {
		line = 0
		for i, text := range file.Lines {
			if !strings.Contains(text, finding.Secret) {
				continue
			}
			if line != 0 {
				return Evidence{}, false, true
			}
			line = i + 1
		}
		if line == 0 {
			return Evidence{}, false, true
		}
	}

	span, ok := locateOccurrence(finding, file.Lines[line-1])
	if !ok {
		return Evidence{}, false, true
	}
	lineOffset := 0
	for i := 0; i < line-1; i++ {
		lineOffset += len(file.Lines[i]) + 1
	}
	return Evidence{
		ScannerName: scannerName,
		Finding:     finding,
		SourcePath:  file.Path,
		Lines:       file.Lines,
		Line:        line,
		LineOffset:  lineOffset,
		LineText:    file.Lines[line-1],
		Content:     strings.Join(file.Lines, "\n"),
		Span:        span,
	}, true, false
}

func locateOccurrence(finding scanner.Finding, line string) (OccurrenceSpan, bool) {
	span := OccurrenceSpan{MatchStart: -1, MatchEnd: -1}
	if finding.Match != "" {
		if finding.StartColumn > 0 && finding.EndColumn >= finding.StartColumn {
			start := finding.StartColumn - 1
			end := finding.EndColumn
			if start >= 0 && end >= start && end <= len(line) && line[start:end] == finding.Match {
				span.MatchStart = start
				span.MatchEnd = end
			}
		}
		if span.MatchStart < 0 {
			if strings.Count(line, finding.Match) != 1 {
				return OccurrenceSpan{}, false
			}
			span.MatchStart = strings.Index(line, finding.Match)
			span.MatchEnd = span.MatchStart + len(finding.Match)
		}
	}

	searchStart := 0
	searchEnd := len(line)
	if span.MatchStart >= 0 {
		searchStart = span.MatchStart
		searchEnd = span.MatchEnd
	}
	segment := line[searchStart:searchEnd]
	if strings.Count(segment, finding.Secret) != 1 {
		return OccurrenceSpan{}, false
	}
	relativeSecret := strings.Index(segment, finding.Secret)
	span.SecretStart = searchStart + relativeSecret
	span.SecretEnd = span.SecretStart + len(finding.Secret)
	if span.MatchStart < 0 {
		span.MatchStart = span.SecretStart
		span.MatchEnd = span.SecretEnd
	}
	return span, true
}
