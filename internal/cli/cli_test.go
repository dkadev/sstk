package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	_ = fn()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf.String()
}

func TestRunListShowsVerificationSupport(t *testing.T) {
	out := captureStdout(t, runList)

	wantYes, wantNo := 0, 0
	for _, s := range registry() {
		if !strings.Contains(out, s.Name()) {
			t.Errorf("list output missing scanner %q:\n%s", s.Name(), out)
		}
		if _, ok := s.(scanner.VerifyingScanner); ok {
			wantYes++
		} else {
			wantNo++
		}
	}

	if got := strings.Count(out, "verification: yes"); got != wantYes {
		t.Errorf("verification: yes appears %d times, want %d (one per verifying scanner):\n%s", got, wantYes, out)
	}
	if got := strings.Count(out, "verification: no"); got != wantNo {
		t.Errorf("verification: no appears %d times, want %d (one per non-verifying scanner):\n%s", got, wantNo, out)
	}
}
