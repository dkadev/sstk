package source

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeSourceFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("failed to create parent directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
}

func TestCacheReadsFileOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target.txt")
	writeSourceFile(t, path, "alpha\r\nbeta\ngamma\n")
	cache := NewCache(dir, DefaultMaxBytes)

	file, ok := cache.Load(path)
	if !ok {
		t.Fatal("expected readable file to load")
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("failed to resolve temp path: %v", err)
	}
	if file.Path != resolvedPath {
		t.Errorf("Path = %q, want %q", file.Path, resolvedPath)
	}
	if want := []string{"alpha", "beta", "gamma"}; !reflect.DeepEqual(file.Lines, want) {
		t.Errorf("Lines = %q, want %q", file.Lines, want)
	}
	again, ok := cache.Load(path)
	if !ok || !reflect.DeepEqual(again, file) {
		t.Errorf("second load = %+v, ok = %v, want cached %+v", again, ok, file)
	}
	if cache.Reads(path) != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads(path))
	}
}

func TestCacheRemembersOversizedMiss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.txt")
	writeSourceFile(t, path, "this file is larger than the cap")
	cache := NewCache(dir, 4)
	for i := 0; i < 2; i++ {
		if _, ok := cache.Load(path); ok {
			t.Fatal("expected oversized file to be skipped")
		}
	}
	if cache.Reads(path) != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads(path))
	}
}

func TestCacheRemembersMissingMiss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.txt")
	cache := NewCache(dir, DefaultMaxBytes)
	for i := 0; i < 2; i++ {
		if _, ok := cache.Load(path); ok {
			t.Fatal("expected missing file to be skipped")
		}
	}
	if cache.Reads(path) != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads(path))
	}
}

func TestCacheSkipsUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unreadable.txt")
	writeSourceFile(t, path, "unreadable")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("failed to remove file permissions: %v", err)
	}
	defer func() {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Errorf("failed to restore file permissions: %v", err)
		}
	}()

	cache := NewCache(dir, DefaultMaxBytes)
	if _, ok := cache.Load(path); ok {
		t.Skip("file permissions are not enforced for this user")
	}
	if _, ok := cache.Load(path); ok {
		t.Fatal("expected unreadable file to stay skipped")
	}
	if cache.Reads(path) != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads(path))
	}
}

func TestCacheSkipsBinaryFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	writeSourceFile(t, path, "text\x00binary")
	cache := NewCache(dir, DefaultMaxBytes)
	if _, ok := cache.Load(path); ok {
		t.Fatal("expected binary-looking file to be skipped")
	}
}

func TestCacheSkipsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	cache := NewCache(dir, DefaultMaxBytes)
	if _, ok := cache.Load(dir); ok {
		t.Fatal("expected non-regular file to be skipped")
	}
	if cache.Reads(dir) != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads(dir))
	}
}

func TestCacheRejectsTraversalOutsideTarget(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("failed to create target: %v", err)
	}
	writeSourceFile(t, filepath.Join(base, "outside.txt"), "outside")
	cache := NewCache(target, DefaultMaxBytes)
	if _, ok := cache.Load("../outside.txt"); ok {
		t.Fatal("expected traversal outside target to be rejected")
	}
}

func TestCacheRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("failed to create target: %v", err)
	}
	outside := filepath.Join(base, "outside.txt")
	writeSourceFile(t, outside, "outside")
	if err := os.Symlink(outside, filepath.Join(target, "link.txt")); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}
	cache := NewCache(target, DefaultMaxBytes)
	if _, ok := cache.Load("link.txt"); ok {
		t.Fatal("expected symlink escape to be rejected")
	}
}

func TestCacheRejectsAmbiguousRelativePath(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "work")
	writeSourceFile(t, filepath.Join(base, "shared.txt"), "joined")
	writeSourceFile(t, filepath.Join(work, "shared.txt"), "direct")
	oldWorkingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatalf("failed to change working directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(oldWorkingDirectory); err != nil {
			t.Errorf("failed to restore working directory: %v", err)
		}
	}()

	cache := NewCache(base, DefaultMaxBytes)
	for i := 0; i < 2; i++ {
		if _, ok := cache.Load("shared.txt"); ok {
			t.Fatal("expected ambiguous relative path to be rejected")
		}
	}
	if cache.Reads("shared.txt") != 1 {
		t.Errorf("Reads = %d, want 1", cache.Reads("shared.txt"))
	}
}

func TestCacheConfinesSingleFileTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	other := filepath.Join(dir, "other.txt")
	writeSourceFile(t, target, "target")
	writeSourceFile(t, other, "other")
	cache := NewCache(target, DefaultMaxBytes)
	if _, ok := cache.Load(target); !ok {
		t.Fatal("expected target file to load")
	}
	if _, ok := cache.Load(other); ok {
		t.Fatal("expected sibling file to be rejected for single-file target")
	}
}

func TestCacheLegacyModeLoadsAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.txt")
	writeSourceFile(t, path, "legacy")
	cache := NewCache("", DefaultMaxBytes)
	if _, ok := cache.Load(path); !ok {
		t.Fatal("expected legacy cache to load absolute path")
	}
}
