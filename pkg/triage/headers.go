package triage

import (
	"fmt"
	"strings"

	"github.com/dkadev/sstk/pkg/scanner"
)

type HeaderClassifier struct {
	Header     string
	Decision   scanner.TriageDecision
	ValidValue func(string) bool
	AllowWeak  bool
}

func (c HeaderClassifier) Classify(evidence Evidence) (scanner.TriageDecision, bool, error) {
	if c.Header == "" || c.ValidValue == nil {
		return scanner.TriageDecision{}, false, fmt.Errorf("invalid header classifier configuration")
	}
	line := evidence.LineText
	colon := strings.IndexByte(line, ':')
	if colon <= 0 || !strings.EqualFold(line[:colon], c.Header) {
		return scanner.TriageDecision{}, false, nil
	}
	value := strings.TrimSpace(line[colon+1:])
	if c.AllowWeak && strings.HasPrefix(value, "W/") {
		value = strings.TrimSpace(value[2:])
		if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			return scanner.TriageDecision{}, false, nil
		}
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	if value != evidence.Finding.Secret || !c.ValidValue(value) {
		return scanner.TriageDecision{}, false, nil
	}
	return c.Decision, true, nil
}

func HTTPHeaderClassifiers() []Classifier {
	return []Classifier{
		HeaderClassifier{
			Header: "Etag",
			Decision: scanner.TriageDecision{
				ClassifierID: "http-header-etag",
				Reason:       "Value is an HTTP ETag content hash",
			},
			ValidValue: isHex32,
			AllowWeak:  true,
		},
		HeaderClassifier{
			Header: "X-Amz-Apigw-Id",
			Decision: scanner.TriageDecision{
				ClassifierID: "http-header-x-amz-apigw-id",
				Reason:       "Value is an AWS API Gateway request ID header",
			},
			ValidValue: isAPIGatewayRequestID,
		},
	}
}

func isHex32(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func isAPIGatewayRequestID(value string) bool {
	if len(value) != 28 || value[len(value)-1] != '=' {
		return false
	}
	for _, r := range value[:len(value)-1] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '/') {
			return false
		}
	}
	return true
}
