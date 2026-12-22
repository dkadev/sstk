package triage

func DefaultClassifiers() []Classifier {
	classifiers := HTTPHeaderClassifiers()
	return append(classifiers, SRIClassifier{}, JavaScriptClassifier{})
}
