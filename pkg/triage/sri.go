package triage

import (
	"encoding/base64"
	"io"
	"strings"

	"golang.org/x/net/html"

	"github.com/dkadev/sstk/pkg/scanner"
)

type SRIClassifier struct{}

type htmlValueSpan struct {
	start int
	end   int
}

func (SRIClassifier) Classify(evidence Evidence) (scanner.TriageDecision, bool, error) {
	decision := scanner.TriageDecision{
		ClassifierID: "html-sri-integrity",
		Reason:       "Value is a subresource integrity hash in an HTML integrity attribute",
	}
	absoluteStart := evidence.LineOffset + evidence.Span.SecretStart
	absoluteEnd := evidence.LineOffset + evidence.Span.SecretEnd
	if absoluteStart < 0 || absoluteEnd < absoluteStart || absoluteEnd > len(evidence.Content) || evidence.Content[absoluteStart:absoluteEnd] != evidence.Finding.Secret {
		return scanner.TriageDecision{}, false, nil
	}
	tokenizer := html.NewTokenizer(strings.NewReader(evidence.Content))
	line := 1
	offset := 0
	for {
		tokenType := tokenizer.Next()
		raw := string(tokenizer.Raw())
		tokenLine := line
		tokenOffset := offset
		line += strings.Count(raw, "\n")
		offset += len(raw)
		if tokenType == html.ErrorToken {
			if tokenizer.Err() == io.EOF {
				return scanner.TriageDecision{}, false, nil
			}
			return scanner.TriageDecision{}, false, tokenizer.Err()
		}
		if tokenType != html.StartTagToken && tokenType != html.SelfClosingTagToken {
			continue
		}
		if evidence.Line < tokenLine || evidence.Line > line || !strings.HasSuffix(strings.TrimSpace(raw), ">") {
			continue
		}
		tagName := htmlStartTagName(raw)
		if !strings.EqualFold(tagName, "script") && !strings.EqualFold(tagName, "link") {
			continue
		}
		span, ok := singleIntegrityValueSpan(raw, tokenizer.Token())
		if !ok {
			continue
		}
		start := tokenOffset + span.start
		end := tokenOffset + span.end
		if start == absoluteStart && end == absoluteEnd && raw[span.start:span.end] == evidence.Finding.Secret && validSRI(evidence.Finding.Secret) {
			return decision, true, nil
		}
	}
}

func htmlStartTagName(raw string) string {
	if len(raw) < 2 || raw[0] != '<' {
		return ""
	}
	start := 1
	end := start
	for end < len(raw) && raw[end] != ' ' && raw[end] != '\t' && raw[end] != '\n' && raw[end] != '\r' && raw[end] != '/' && raw[end] != '>' {
		end++
	}
	return raw[start:end]
}

func integrityValueSpans(raw string) []htmlValueSpan {
	spans := make([]htmlValueSpan, 0)
	i := 1
	for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' && raw[i] != '/' && raw[i] != '>' {
		i++
	}
	for i < len(raw) {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r' || raw[i] == '/') {
			i++
		}
		if i >= len(raw) || raw[i] == '>' {
			break
		}
		nameStart := i
		for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' && raw[i] != '=' && raw[i] != '/' && raw[i] != '>' {
			i++
		}
		if nameStart == i {
			i++
			continue
		}
		name := raw[nameStart:i]
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i >= len(raw) || raw[i] != '=' {
			continue
		}
		i++
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i >= len(raw) {
			break
		}
		start := i
		end := i
		if raw[i] == '\'' || raw[i] == '"' {
			quote := raw[i]
			i++
			start = i
			closed := false
			for i < len(raw) {
				if raw[i] == quote {
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil
			}
			end = i
			i++
		} else {
			for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' && raw[i] != '>' {
				i++
			}
			end = i
		}
		if strings.EqualFold(name, "integrity") {
			spans = append(spans, htmlValueSpan{start: start, end: end})
		}
	}
	return spans
}

func singleIntegrityValueSpan(raw string, token html.Token) (htmlValueSpan, bool) {
	spans := integrityValueSpans(raw)
	if len(spans) != 1 {
		return htmlValueSpan{}, false
	}
	count := 0
	value := ""
	for _, attribute := range token.Attr {
		if strings.EqualFold(attribute.Key, "integrity") {
			count++
			value = attribute.Val
		}
	}
	if count != 1 {
		return htmlValueSpan{}, false
	}
	span := spans[0]
	if value != raw[span.start:span.end] {
		return htmlValueSpan{}, false
	}
	return span, true
}

func validSRI(value string) bool {
	algorithm := ""
	encoded := ""
	digestLength := 0
	for _, candidate := range []struct {
		prefix string
		length int
	}{
		{prefix: "sha256-", length: 32},
		{prefix: "sha384-", length: 48},
		{prefix: "sha512-", length: 64},
	} {
		if strings.HasPrefix(value, candidate.prefix) {
			algorithm = candidate.prefix
			encoded = strings.TrimPrefix(value, candidate.prefix)
			digestLength = candidate.length
			break
		}
	}
	if algorithm == "" || encoded == "" {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != digestLength {
		return false
	}
	return base64.StdEncoding.EncodedLen(len(decoded)) == len(encoded)
}
