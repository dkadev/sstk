package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func requireFileContent(t *testing.T, path, want string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %s: %v", path, err)
	}
	if string(content) != want {
		t.Errorf("content of %s = %q, want %q", path, content, want)
	}
}

func TestWriteResultFilesRejectsExternalTriageSymlink(t *testing.T) {
	scanDir := t.TempDir()
	external := filepath.Join(t.TempDir(), "external.json")
	if err := os.WriteFile(external, []byte("keep-external"), 0o644); err != nil {
		t.Fatalf("failed to write external file: %v", err)
	}
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Symlink(external, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want external symlink rejection", err)
	}
	requireFileContent(t, external, "keep-external")
	if _, statErr := os.Stat(filepath.Join(scanDir, "results.json")); !os.IsNotExist(statErr) {
		t.Error("main output was written before symlink validation")
	}
}

func TestWriteResultFilesRejectsDanglingTriageSymlink(t *testing.T) {
	scanDir := t.TempDir()
	external := filepath.Join(t.TempDir(), "missing.json")
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Symlink(external, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want dangling symlink rejection", err)
	}
	if _, statErr := os.Stat(external); !os.IsNotExist(statErr) {
		t.Error("dangling symlink target was created")
	}
}

func TestWriteResultFilesRejectsSymlinkedTriageDirectory(t *testing.T) {
	scanDir := t.TempDir()
	externalDir := t.TempDir()
	if err := os.Symlink(externalDir, filepath.Join(scanDir, "false_positives")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want directory symlink rejection", err)
	}
	if _, statErr := os.Stat(filepath.Join(externalDir, "results.json")); !os.IsNotExist(statErr) {
		t.Error("output was written through symlinked triage directory")
	}
}

func TestWriteResultFilesRejectsMainHardlink(t *testing.T) {
	scanDir := t.TempDir()
	mainPath := filepath.Join(scanDir, "results.json")
	if err := os.WriteFile(mainPath, []byte("keep-main"), 0o644); err != nil {
		t.Fatalf("failed to write main file: %v", err)
	}
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Link(mainPath, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want hard-link collision", err)
	}
	requireFileContent(t, mainPath, "keep-main")
}

func TestWriteResultFilesRejectsRawHardlink(t *testing.T) {
	scanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create raw directory: %v", err)
	}
	rawPath := rawOutputPath(scanDir, "gitleaks")
	if err := os.WriteFile(rawPath, []byte("keep-raw"), 0o644); err != nil {
		t.Fatalf("failed to write raw file: %v", err)
	}
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Link(rawPath, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	results := []*scanner.ScanResult{{ScannerName: "gitleaks", RawOutput: []byte("keep-raw")}}
	err := writeResultFiles(scanDir, "", []string{"json"}, results, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want raw hard-link collision", err)
	}
	requireFileContent(t, rawPath, "keep-raw")
}

func TestWriteResultFilesRejectsMainRawOutputPath(t *testing.T) {
	scanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create raw directory: %v", err)
	}
	rawPath := rawOutputPath(scanDir, "gitleaks")
	if err := os.WriteFile(rawPath, []byte("keep-raw"), 0o644); err != nil {
		t.Fatalf("failed to write raw file: %v", err)
	}
	results := []*scanner.ScanResult{{ScannerName: "gitleaks", RawOutput: []byte("keep-raw")}}
	err := writeResultFiles(scanDir, rawPath, []string{"json"}, results, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want main/raw collision", err)
	}
	requireFileContent(t, rawPath, "keep-raw")
}

func TestWriteResultFilesRejectsMainHardlinkToRawOutput(t *testing.T) {
	scanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create raw directory: %v", err)
	}
	rawPath := rawOutputPath(scanDir, "gitleaks")
	if err := os.WriteFile(rawPath, []byte("keep-raw"), 0o644); err != nil {
		t.Fatalf("failed to write raw file: %v", err)
	}
	mainPath := filepath.Join(scanDir, "custom.json")
	if err := os.Link(rawPath, mainPath); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	results := []*scanner.ScanResult{{ScannerName: "gitleaks", RawOutput: []byte("keep-raw")}}
	err := writeResultFiles(scanDir, mainPath, []string{"json"}, results, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want main hard-link/raw collision", err)
	}
	requireFileContent(t, rawPath, "keep-raw")
}

func TestWriteResultFilesRejectsMainScanLogPath(t *testing.T) {
	scanDir := t.TempDir()
	logPath := filepath.Join(scanDir, "scan.log")
	if err := os.WriteFile(logPath, []byte("keep-log"), 0o644); err != nil {
		t.Fatalf("failed to write scan log: %v", err)
	}
	err := writeResultFiles(scanDir, logPath, []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want main/scan-log collision", err)
	}
	requireFileContent(t, logPath, "keep-log")
}
