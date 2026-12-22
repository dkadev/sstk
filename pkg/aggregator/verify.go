package aggregator

import (
	"bytes"
	"os"
	"strings"

	"github.com/dkadev/sstk/pkg/scanner"
)

// defaultLineCacheMaxBytes caps how many bytes of a file the location
// verification cache will read; larger files keep scanner-reported locations
const defaultLineCacheMaxBytes = 1 << 20 // 1 MiB

// fileLines is the cached verification view of one file: its lines when
// usable, or a remembered miss so the file is not probed again
type fileLines struct {
	lines []string // index i holds line i+1
	ok    bool
}

// lineCache caches the lines of files read during location verification so
// each file is built once, on first touch, and reused afterwards
type lineCache struct {
	maxBytes int64
	files    map[string]fileLines
	reads    map[string]int // test hook: actual file reads per path
}

func newLineCache(maxBytes int64) *lineCache {
	return &lineCache{
		maxBytes: maxBytes,
		files:    make(map[string]fileLines),
		reads:    make(map[string]int),
	}
}

// lines returns the content of path split into lines. ok is false when the
// file cannot be used for verification: missing, unreadable, binary-looking,
// or larger than the cache cap. The result, including a miss, is built once
// per file and reused.
func (c *lineCache) lines(path string) ([]string, bool) {
	if entry, cached := c.files[path]; cached {
		return entry.lines, entry.ok
	}
	c.reads[path]++
	lines, ok := readFileLines(path, c.maxBytes)
	c.files[path] = fileLines{lines: lines, ok: ok}
	return lines, ok
}

// readFileLines reads path and splits it into lines, trimming CR from line
// ends. It reports unusable for unreadable files, files that are not regular
// files, files larger than maxBytes, and binary-looking content (containing a
// NUL byte). The stat check bounds the read: oversized files and special
// files (FIFOs, device nodes) are rejected before any content is read.
func readFileLines(path string, maxBytes int64) ([]string, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if int64(len(data)) > maxBytes {
		return nil, false
	}
	if bytes.IndexByte(data, 0) != -1 {
		return nil, false
	}
	content := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(content, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines, true
}

// verifyLocations checks an aggregated finding's reported locations against
// file content and corrects the primary location and occurrence list so they
// point at a line whose content contains the secret value in raw or
// normalized form (design D3). When nothing verifies - file missing,
// unreadable, binary, oversized, or the secret absent - the reported values
// are kept unchanged.
func (f *AggregatedFinding) verifyLocations(cache *lineCache, mode string) {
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
func (f *AggregatedFinding) verifyValueLocations(cache *lineCache, raw, normalized string) {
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
func (f *AggregatedFinding) verifySingleLocation(cache *lineCache, raw, normalized string) {
	if lineVerifies(cache, f.File, f.Line, raw, normalized) {
		return
	}
	lines, ok := cache.lines(f.File)
	if !ok {
		return
	}
	if line, found := findLine(lines, raw); found {
		f.Line = line
		return
	}
	if normalized == raw {
		return
	}
	if line, found := findLine(lines, normalized); found {
		f.Line = line
	}
}

// lineVerifies reports whether the given 1-based line of file contains the
// secret in raw or normalized form
func lineVerifies(cache *lineCache, file string, line int, raw, normalized string) bool {
	lines, ok := cache.lines(file)
	if !ok {
		return false
	}
	return lineContains(lines, line, raw) || lineContains(lines, line, normalized)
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
