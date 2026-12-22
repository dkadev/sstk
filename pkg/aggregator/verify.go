package aggregator

import (
	"strings"

	"github.com/dkadev/sstk/internal/source"
	"github.com/dkadev/sstk/pkg/scanner"
)

// verifyLocations checks an aggregated finding's reported locations against
// file content and corrects the primary location and occurrence list so they
// point at a line whose content contains the secret value in raw or
// normalized form (design D3). When nothing verifies - file missing,
// unreadable, binary, oversized, or the secret absent - the reported values
// are kept unchanged.
func (f *AggregatedFinding) verifyLocations(cache *source.Cache, mode string) {
	if f.Secret == "" {
		return
	}
	raw := f.Secret
	normalized := scanner.NormalizeSecret(raw)

	if mode == DedupByLocation {
		f.verifySingleLocation(cache, raw, normalized)
		return
	}
	f.verifyValueLocations(cache, raw, normalized)
}

// verifyValueLocations verifies the primary location and every occurrence of
// a value-mode finding. The first verifiable candidate becomes the primary;
// unverifiable occurrences are dropped from the occurrence list as long as at
// least one verifiable location remains. If no location verifies, all
// reported locations are kept unchanged.
func (f *AggregatedFinding) verifyValueLocations(cache *source.Cache, raw, normalized string) {
	// The primary location is also the first occurrence in value mode; the
	// seen-set keeps the duplicate from being considered twice
	candidates := make([]Occurrence, 0, len(f.Occurrences)+1)
	candidates = append(candidates, Occurrence{File: f.File, Line: f.Line})
	candidates = append(candidates, f.Occurrences...)

	seen := make(map[Occurrence]bool, len(candidates))
	kept := make([]Occurrence, 0, len(candidates))
	primary := Occurrence{File: f.File, Line: f.Line}
	verified := false
	for _, cand := range candidates {
		if seen[cand] {
			continue
		}
		seen[cand] = true
		if !lineVerifies(cache, cand.File, cand.Line, raw, normalized) {
			continue
		}
		if !verified {
			primary = cand
			verified = true
		}
		kept = append(kept, cand)
	}
	if !verified {
		return
	}
	f.File = primary.File
	f.Line = primary.Line
	f.Occurrences = kept
}

// verifySingleLocation verifies the one reported location of a location-mode
// finding. There are no other reporters to consult, so when the reported line
// does not contain the secret the file is searched for a line that does; when
// the file is unusable or the secret is not in it, the reported location is
// kept unchanged.
func (f *AggregatedFinding) verifySingleLocation(cache *source.Cache, raw, normalized string) {
	if lineVerifies(cache, f.File, f.Line, raw, normalized) {
		return
	}
	file, ok := cache.Load(f.File)
	if !ok {
		return
	}
	if line, found := findLine(file.Lines, raw); found {
		f.Line = line
		return
	}
	if normalized == raw {
		return
	}
	if line, found := findLine(file.Lines, normalized); found {
		f.Line = line
	}
}

// lineVerifies reports whether the given 1-based line of file contains the
// secret in raw or normalized form
func lineVerifies(cache *source.Cache, file string, line int, raw, normalized string) bool {
	sourceFile, ok := cache.Load(file)
	if !ok {
		return false
	}
	return lineContains(sourceFile.Lines, line, raw) || lineContains(sourceFile.Lines, line, normalized)
}

// lineContains reports whether the 1-based line number is within the file and
// its content contains needle
func lineContains(lines []string, line int, needle string) bool {
	if line < 1 || line > len(lines) {
		return false
	}
	return strings.Contains(lines[line-1], needle)
}

// findLine returns the 1-based number of the first line containing needle
func findLine(lines []string, needle string) (int, bool) {
	if needle == "" {
		return 0, false
	}
	for i, line := range lines {
		if strings.Contains(line, needle) {
			return i + 1, true
		}
	}
	return 0, false
}
