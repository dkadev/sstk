package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/output"
	"github.com/dkadev/sstk/pkg/scanner"
)

type resultFilePair struct {
	format     string
	mainPath   string
	triagePath string
}

func triageOutputPath(mainPath string) string {
	return filepath.Join(filepath.Dir(mainPath), "false_positives", filepath.Base(mainPath))
}

func rawOutputPath(scanDir, scannerName string) string {
	return filepath.Join(scanDir, "raw_outputs", fmt.Sprintf("%s_output.json", scannerName))
}

func resultFilePairs(scanDir, outputFile string, formats []string) []resultFilePair {
	pairs := make([]resultFilePair, 0, len(formats))
	for _, format := range formats {
		mainPath := outputFile
		if mainPath == "" {
			mainPath = filepath.Join(scanDir, "results."+format)
		}
		pairs = append(pairs, resultFilePair{format: format, mainPath: mainPath, triagePath: triageOutputPath(mainPath)})
	}
	return pairs
}

func validateResultFiles(scanDir, outputFile string, formats []string, results []*scanner.ScanResult) error {
	return validateResultPaths(scanDir, resultFilePairs(scanDir, outputFile, formats), results)
}

func writeResultFiles(scanDir, outputFile string, formats []string, results []*scanner.ScanResult, aggregated *scanAggregation, showSecrets bool) error {
	if aggregated == nil || aggregated.Main == nil || aggregated.Triaged == nil {
		return fmt.Errorf("no result to write")
	}
	pairs := resultFilePairs(scanDir, outputFile, formats)
	if err := validateResultPaths(scanDir, pairs, results); err != nil {
		return err
	}

	for _, pair := range pairs {
		if err := os.MkdirAll(filepath.Dir(pair.triagePath), 0o755); err != nil {
			return fmt.Errorf("failed to create triage output directory %q: %w", filepath.Dir(pair.triagePath), err)
		}
		if err := writeOneResultFile(pair.mainPath, pair.format, aggregated.Main, showSecrets, false); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Results saved to: %s\n", pair.mainPath)
		if err := writeOneResultFile(pair.triagePath, pair.format, aggregated.Triaged, showSecrets, true); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Likely false positives saved to: %s\n", pair.triagePath)
	}
	return nil
}

func writeOneResultFile(path, format string, result *aggregator.AggregatedResult, showSecrets, triaged bool) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("failed to create results file %q: %w", path, err)
	}
	if triaged {
		err = output.WriteTriage(file, format, result, showSecrets)
	} else {
		err = output.Write(file, format, result, showSecrets)
	}
	if err != nil {
		file.Close()
		return fmt.Errorf("failed to write results file %q: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("failed to close results file %q: %w", path, err)
	}
	return nil
}

func validateResultPaths(scanDir string, pairs []resultFilePair, results []*scanner.ScanResult) error {
	if err := rejectProtectedSymlinks(scanDir, results); err != nil {
		return err
	}
	mainPaths := make([]string, 0, len(pairs))
	triagePaths := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		if err := rejectMainSymlink(pair); err != nil {
			return err
		}
		if err := rejectTriageSymlinks(pair); err != nil {
			return err
		}
		mainPaths = append(mainPaths, pair.mainPath)
		triagePaths = append(triagePaths, pair.triagePath)
	}
	rawProtected := []string{filepath.Join(scanDir, "scan.log")}
	for _, result := range results {
		if result != nil {
			rawProtected = append(rawProtected, rawOutputPath(scanDir, result.ScannerName))
		}
	}
	if err := validatePathSet("main output", mainPaths, rawProtected); err != nil {
		return err
	}
	triageProtected := append(append([]string(nil), mainPaths...), rawProtected...)
	return validatePathSet("triage output", triagePaths, triageProtected)
}

func rejectProtectedSymlinks(scanDir string, results []*scanner.ScanResult) error {
	paths := []string{scanDir, filepath.Join(scanDir, "raw_outputs"), filepath.Join(scanDir, "scan.log")}
	for _, result := range results {
		if result != nil {
			paths = append(paths, rawOutputPath(scanDir, result.ScannerName))
		}
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("failed to inspect protected output path %q: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("protected output path %q is a symlink", path)
		}
	}
	return nil
}

func rejectMainSymlink(pair resultFilePair) error {
	info, err := os.Lstat(pair.mainPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to inspect main output path %q: %w", pair.mainPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("main output path %q is a symlink", pair.mainPath)
	}
	return nil
}

func rejectTriageSymlinks(pair resultFilePair) error {
	parent := filepath.Dir(pair.mainPath)
	relative, err := filepath.Rel(parent, pair.triagePath)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("invalid triage output path %q", pair.triagePath)
	}
	current := parent
	for _, component := range strings.Split(relative, string(os.PathSeparator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("failed to inspect triage output path %q: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("triage output path %q contains symlink component %q", pair.triagePath, current)
		}
	}
	return nil
}

func validatePathSet(role string, paths, protected []string) error {
	for i, path := range paths {
		for _, protectedPath := range protected {
			collision, err := pathsCollide(path, protectedPath)
			if err != nil {
				return fmt.Errorf("failed to compare output paths %q and %q: %w", path, protectedPath, err)
			}
			if collision {
				return fmt.Errorf("%s path %q collides with protected output %q", role, path, protectedPath)
			}
		}
		for j := 0; j < i; j++ {
			collision, err := pathsCollide(path, paths[j])
			if err != nil {
				return fmt.Errorf("failed to compare output paths %q and %q: %w", path, paths[j], err)
			}
			if collision {
				return fmt.Errorf("%s path %q collides with %q", role, path, paths[j])
			}
		}
	}
	return nil
}

func pathsCollide(left, right string) (bool, error) {
	leftCanonical, err := canonicalResultPath(left)
	if err != nil {
		return false, err
	}
	rightCanonical, err := canonicalResultPath(right)
	if err != nil {
		return false, err
	}
	if leftCanonical == rightCanonical {
		return true, nil
	}
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	if leftErr == nil && rightErr == nil && os.SameFile(leftInfo, rightInfo) {
		return true, nil
	}
	if leftErr != nil && !os.IsNotExist(leftErr) {
		return false, leftErr
	}
	if rightErr != nil && !os.IsNotExist(rightErr) {
		return false, rightErr
	}
	return false, nil
}

func canonicalResultPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	current := absolute
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}
