package source

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

const DefaultMaxBytes int64 = 1 << 20

type File struct {
	Path  string
	Lines []string
}

type targetInfo struct {
	root   string
	file   bool
	legacy bool
	ok     bool
}

type cacheEntry struct {
	file File
	ok   bool
}

type Cache struct {
	maxBytes int64
	target   targetInfo
	files    map[string]cacheEntry
	reads    map[string]int
}

func NewCache(target string, maxBytes int64) *Cache {
	return &Cache{
		maxBytes: maxBytes,
		target:   resolveTarget(target),
		files:    make(map[string]cacheEntry),
		reads:    make(map[string]int),
	}
}

func (c *Cache) Load(path string) (File, bool) {
	if entry, cached := c.files[path]; cached {
		return entry.file, entry.ok
	}
	c.reads[path]++

	resolved, ok := c.resolve(path)
	if !ok {
		c.files[path] = cacheEntry{}
		return File{}, false
	}
	file, ok := readFile(resolved, c.maxBytes)
	c.files[path] = cacheEntry{file: file, ok: ok}
	return file, ok
}

func (c *Cache) Reads(path string) int {
	return c.reads[path]
}

func resolveTarget(target string) targetInfo {
	if target == "" {
		return targetInfo{legacy: true, ok: true}
	}
	absolute, err := filepath.Abs(target)
	if err != nil {
		return targetInfo{}
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return targetInfo{}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return targetInfo{}
	}
	return targetInfo{root: resolved, file: !info.IsDir(), ok: true}
}

func (c *Cache) resolve(path string) (string, bool) {
	if path == "" || !c.target.ok {
		return "", false
	}

	candidates := c.candidates(path)
	resolvedPath := ""
	for _, candidate := range candidates {
		absolute, err := filepath.Abs(candidate)
		if err != nil {
			continue
		}
		resolved, err := filepath.EvalSymlinks(absolute)
		if err != nil || !c.withinTarget(resolved) {
			continue
		}
		if resolvedPath != "" && resolvedPath != resolved {
			return "", false
		}
		resolvedPath = resolved
	}
	return resolvedPath, resolvedPath != ""
}

func (c *Cache) candidates(path string) []string {
	if c.target.legacy || filepath.IsAbs(path) {
		return []string{path}
	}

	root := c.target.root
	if c.target.file {
		root = filepath.Dir(root)
	}
	direct, err := filepath.Abs(path)
	if err != nil {
		direct = path
	}
	joined := filepath.Join(root, path)
	if direct == joined {
		return []string{direct}
	}
	return []string{direct, joined}
}

func (c *Cache) withinTarget(candidate string) bool {
	if c.target.legacy {
		return true
	}
	if c.target.file {
		return candidate == c.target.root
	}
	relative, err := filepath.Rel(c.target.root, candidate)
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func readFile(path string, maxBytes int64) (File, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return File{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) > maxBytes || bytes.IndexByte(data, 0) != -1 {
		return File{}, false
	}
	content := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(content, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return File{Path: path, Lines: lines}, true
}
