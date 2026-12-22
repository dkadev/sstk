package triage

import (
	"regexp"
	"strings"

	"github.com/dkadev/sstk/pkg/scanner"
)

var minifiedDefaultVoidPattern = regexp.MustCompile(`(?:^|[;,{}\[\]()=:+!?])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*\.default[ \t]*=[ \t]*void(?:[ \t]+0)?)(?:$|[^A-Za-z0-9_$.])`)

type JavaScriptClassifier struct{}

func (JavaScriptClassifier) Classify(evidence Evidence) (scanner.TriageDecision, bool, error) {
	if evidence.ScannerName != "gitleaks" || evidence.Finding.RuleID != "generic-api-key" || evidence.Finding.Match == "" {
		return scanner.TriageDecision{}, false, nil
	}
	match := evidence.Finding.Match
	if evidence.Span.MatchStart < 0 {
		return scanner.TriageDecision{}, false, nil
	}
	indices := minifiedDefaultVoidPattern.FindStringSubmatchIndex(match)
	if indices == nil {
		return scanner.TriageDecision{}, false, nil
	}
	expression := match[indices[2]:indices[3]]
	expressionStart := evidence.Span.MatchStart + indices[2]
	expressionEnd := evidence.Span.MatchStart + indices[3]
	if expressionStart < 0 || expressionEnd < expressionStart || expressionEnd > len(evidence.LineText) || evidence.LineText[expressionStart:expressionEnd] != expression {
		return scanner.TriageDecision{}, false, nil
	}
	secret := evidence.Finding.Secret
	if !strings.Contains(secret, "void") || !strings.Contains(expression, secret) {
		return scanner.TriageDecision{}, false, nil
	}
	secretStart := strings.Index(expression, secret)
	secretEnd := secretStart + len(secret)
	if (secretStart > 0 && isJavaScriptIdentifierByte(expression[secretStart-1])) || (secretEnd < len(expression) && isJavaScriptIdentifierByte(expression[secretEnd])) {
		return scanner.TriageDecision{}, false, nil
	}
	if expressionStart+secretStart != evidence.Span.SecretStart || expressionStart+secretEnd != evidence.Span.SecretEnd {
		return scanner.TriageDecision{}, false, nil
	}
	if strings.HasSuffix(expression, "void") && strings.HasPrefix(strings.TrimLeft(match[indices[3]:], " \t"), "0") {
		return scanner.TriageDecision{}, false, nil
	}
	absoluteExpressionStart := evidence.LineOffset + expressionStart
	if absoluteExpressionStart < 0 || absoluteExpressionStart+len(expression) > len(evidence.Content) || evidence.Content[absoluteExpressionStart:absoluteExpressionStart+len(expression)] != expression {
		return scanner.TriageDecision{}, false, nil
	}
	if !javaScriptCodePrefix(evidence.Content[:absoluteExpressionStart]) {
		return scanner.TriageDecision{}, false, nil
	}
	return scanner.TriageDecision{
		ClassifierID: "javascript-minified-default-void",
		Reason:       "Value is a minified JavaScript default assignment expression",
	}, true, nil
}

func isJavaScriptIdentifierByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || value == '_' || value == '$'
}

type javaScriptLexState int

const (
	javaScriptCode javaScriptLexState = iota
	javaScriptSingleQuote
	javaScriptDoubleQuote
	javaScriptTemplate
	javaScriptLineComment
	javaScriptBlockComment
	javaScriptRegex
	javaScriptRegexClass
)

func javaScriptCodePrefix(prefix string) bool {
	state := javaScriptCode
	escaped := false
	parenStack := make([]bool, 0)
	lastParenControl := false
	lastParenValid := false
	for i := 0; i < len(prefix); i++ {
		current := prefix[i]
		switch state {
		case javaScriptCode:
			switch current {
			case '(':
				parenStack = append(parenStack, javaScriptControlKeyword(prefix, i))
			case ')':
				if len(parenStack) == 0 {
					lastParenValid = false
				} else {
					lastParenControl = parenStack[len(parenStack)-1]
					parenStack = parenStack[:len(parenStack)-1]
					lastParenValid = true
				}
			case '\'':
				state = javaScriptSingleQuote
			case '"':
				state = javaScriptDoubleQuote
			case '`':
				state = javaScriptTemplate
			case '/':
				if i+1 < len(prefix) && prefix[i+1] == '/' {
					state = javaScriptLineComment
					i++
					continue
				}
				if i+1 < len(prefix) && prefix[i+1] == '*' {
					state = javaScriptBlockComment
					i++
					continue
				}
				allowed, certain := javaScriptRegexAllowed(prefix, i, lastParenControl, lastParenValid)
				if !certain {
					return false
				}
				if allowed {
					state = javaScriptRegex
				}
			}
		case javaScriptSingleQuote, javaScriptDoubleQuote:
			if escaped {
				escaped = false
				continue
			}
			if current == '\\' {
				escaped = true
				continue
			}
			if current == '\n' || current == '\r' {
				return false
			}
			if state == javaScriptSingleQuote && current == '\'' || state == javaScriptDoubleQuote && current == '"' {
				state = javaScriptCode
			}
		case javaScriptTemplate:
			if escaped {
				escaped = false
				continue
			}
			if current == '\\' {
				escaped = true
				continue
			}
			if current == '`' {
				state = javaScriptCode
			}
		case javaScriptLineComment:
			if current == '\n' || current == '\r' {
				state = javaScriptCode
			}
		case javaScriptBlockComment:
			if current == '*' && i+1 < len(prefix) && prefix[i+1] == '/' {
				state = javaScriptCode
				i++
			}
		case javaScriptRegex:
			if escaped {
				escaped = false
				continue
			}
			if current == '\\' {
				escaped = true
				continue
			}
			if current == '\n' || current == '\r' {
				return false
			}
			if current == '[' {
				state = javaScriptRegexClass
			} else if current == '/' {
				state = javaScriptCode
			}
		case javaScriptRegexClass:
			if escaped {
				escaped = false
				continue
			}
			if current == '\\' {
				escaped = true
				continue
			}
			if current == '\n' || current == '\r' {
				return false
			}
			if current == ']' {
				state = javaScriptRegex
			}
		}
	}
	return state == javaScriptCode && !escaped
}

func javaScriptRegexAllowed(prefix string, slash int, parenControl, parenValid bool) (bool, bool) {
	i := slash - 1
	for i >= 0 && (prefix[i] == ' ' || prefix[i] == '\t') {
		i--
	}
	if i < 0 {
		return true, true
	}
	current := prefix[i]
	if current == ')' {
		if !parenValid {
			return false, false
		}
		return parenControl, true
	}
	if current == ']' {
		return false, true
	}
	if strings.ContainsRune("([{:;,=:!&|?+-*%^~<>", rune(current)) {
		return true, true
	}
	if isJavaScriptIdentifierByte(current) {
		start := i
		for start > 0 && isJavaScriptIdentifierByte(prefix[start-1]) {
			start--
		}
		switch prefix[start : i+1] {
		case "return", "case", "throw", "typeof", "instanceof", "in", "of", "delete", "void", "new", "yield", "await", "else", "do", "finally":
			return true, true
		default:
			return false, true
		}
	}
	if current == '"' || current == '\'' || current == '`' {
		return false, true
	}
	return false, false
}

func javaScriptControlKeyword(prefix string, open int) bool {
	end := open - 1
	for end >= 0 && (prefix[end] == ' ' || prefix[end] == '\t') {
		end--
	}
	if end < 0 || !isJavaScriptIdentifierByte(prefix[end]) {
		return false
	}
	start := end
	for start > 0 && isJavaScriptIdentifierByte(prefix[start-1]) {
		start--
	}
	switch prefix[start : end+1] {
	case "if", "for", "while", "switch", "catch", "with":
		return true
	default:
		return false
	}
}
