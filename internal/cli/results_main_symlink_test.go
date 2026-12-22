package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func TestWriteResultFilesRejectsExternalMainSymlink(t *testing.T) {
	scanDir := t.TempDir()
	external := filepath.Join(t.TempDir(), "external.json")
	if err := os.WriteFile(external, []byte("keep-external"), 0o644); err != nil {
		t.Fatalf("failed to write external file: %v", err)
	}
	if err := os.Symlink(external, filepath.Join(scanDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want main symlink rejection", err)
	}
	requireFileContent(t, external, "keep-external")
}

func TestValidateResultFilesRejectsDanglingMainSymlinkToFutureRawOutput(t *testing.T) {
	scanDir := t.TempDir()
	rawPath := rawOutputPath(scanDir, "gitleaks")
	if err := os.Symlink(rawPath, filepath.Join(scanDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	results := []*scanner.ScanResult{{ScannerName: "gitleaks", RawOutput: []byte("raw")}}
	err := validateResultFiles(scanDir, "", []string{"json"}, results)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want dangling main symlink rejection", err)
	}
	if _, statErr := os.Stat(rawPath); !os.IsNotExist(statErr) {
		t.Error("future raw output was created during preflight")
	}
	if _, statErr := os.Stat(filepath.Join(scanDir, "raw_outputs")); !os.IsNotExist(statErr) {
		t.Error("raw output directory was created during preflight")
	}
}

func TestValidateResultFilesRejectsProtectedRawDirectorySymlink(t *testing.T) {
	scanDir := t.TempDir()
	externalDir := t.TempDir()
	if err := os.Symlink(externalDir, filepath.Join(scanDir, "raw_outputs")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := validateResultFiles(scanDir, "", []string{"json"}, nil)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want protected directory symlink rejection", err)
	}
}

func TestValidateResultFilesRejectsScanDirectorySymlink(t *testing.T) {
	base := t.TempDir()
	externalDir := t.TempDir()
	scanDir := filepath.Join(base, "scan")
	if err := os.Symlink(externalDir, scanDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := validateResultFiles(scanDir, "", []string{"json"}, nil)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want scan directory symlink rejection", err)
	}
}
