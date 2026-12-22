package scanner

import "testing"

func TestNormalizeSecretDecodesURIValues(t *testing.T) {
	got := NormalizeSecret("mongodb://admin:P%40ss@localhost:27017/shopflow")
	want := "mongodb://admin:P@ss@localhost:27017/shopflow"
	if got != want {
		t.Errorf("NormalizeSecret = %q, want %q", got, want)
	}
}

func TestNormalizeSecretKeepsNonURIValues(t *testing.T) {
	for _, value := range []string{"sk_live_abc123", "P%40ss", "P@ss"} {
		if got := NormalizeSecret(value); got != value {
			t.Errorf("NormalizeSecret(%q) = %q, want unchanged", value, got)
		}
	}
}

func TestNormalizeSecretKeepsInvalidEscapes(t *testing.T) {
	for _, value := range []string{"http://h/p%zz", "http://h/p%2", "http://h/100%"} {
		if got := NormalizeSecret(value); got != value {
			t.Errorf("NormalizeSecret(%q) = %q, want unchanged", value, got)
		}
	}
}

func TestNormalizeSecretKeepsUnescapedURIValues(t *testing.T) {
	value := "mongodb://admin:P@ss@localhost:27017/shopflow"
	if got := NormalizeSecret(value); got != value {
		t.Errorf("NormalizeSecret(%q) = %q, want unchanged", value, got)
	}
}

func TestNormalizeSecretKeepsEmptyValue(t *testing.T) {
	if got := NormalizeSecret(""); got != "" {
		t.Errorf("NormalizeSecret(\"\") = %q, want empty", got)
	}
}
