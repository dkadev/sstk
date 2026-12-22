package triage

import "testing"

func TestDefaultClassifiers(t *testing.T) {
	classifiers := DefaultClassifiers()
	if len(classifiers) != 4 {
		t.Fatalf("got %d classifiers, want 4", len(classifiers))
	}
	for i, classifier := range classifiers {
		if classifier == nil {
			t.Errorf("classifier %d is nil", i)
		}
	}
	if _, ok := classifiers[2].(SRIClassifier); !ok {
		t.Errorf("classifier 2 has type %T, want SRIClassifier", classifiers[2])
	}
	if _, ok := classifiers[3].(JavaScriptClassifier); !ok {
		t.Errorf("classifier 3 has type %T, want JavaScriptClassifier", classifiers[3])
	}
}
