package aggregator

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

var (
	secretA  = scanner.Finding{File: "a.env", Line: 1, Secret: "secret-a", SecretHash: "hash-a", RuleID: "rule-1"}
	secretA2 = scanner.Finding{File: "other.txt", Line: 9, Secret: "secret-a", SecretHash: "hash-a", RuleID: "rule-1"}
	secretB  = scanner.Finding{File: "b.env", Line: 2, Secret: "secret-b", SecretHash: "hash-b", RuleID: "rule-2"}
)

func TestAggregateByValue(t *testing.T) {
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{secretA}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{secretA, secretB}},
		{ScannerName: "noseyparker", Findings: []scanner.Finding{secretA2}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got.TotalFindings != 4 {
		t.Errorf("TotalFindings = %d, want 4", got.TotalFindings)
	}
	if got.UniqueSecrets != 2 {
		t.Errorf("UniqueSecrets = %d, want 2", got.UniqueSecrets)
	}

	byHash := make(map[string]AggregatedFinding, len(got.Findings))
	for _, f := range got.Findings {
		byHash[f.SecretHash] = f
	}

	fa, ok := byHash["hash-a"]
	if !ok {
		t.Fatal("missing finding with hash-a")
	}
	// Same value found in two locations by three scanners: one finding,
	// all scanners listed, all locations tracked
	if len(fa.FoundBy) != 3 {
		t.Errorf("FoundBy = %v, want 3 scanners", fa.FoundBy)
	}
	if len(fa.Occurrences) != 2 {
		t.Errorf("Occurrences = %v, want 2 locations", fa.Occurrences)
	}
	want := Occurrence{File: "other.txt", Line: 9}
	found := false
	for _, o := range fa.Occurrences {
		if o == want {
			found = true
		}
	}
	if !found {
		t.Errorf("Occurrences missing other.txt:9: %v", fa.Occurrences)
	}

	fb, ok := byHash["hash-b"]
	if !ok {
		t.Fatal("missing finding with hash-b")
	}
	if len(fb.FoundBy) != 1 || fb.FoundBy[0] != "trufflehog" {
		t.Errorf("FoundBy = %v, want [trufflehog]", fb.FoundBy)
	}
}

func TestAggregateByLocation(t *testing.T) {
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{secretA}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{secretA2, secretA}},
	}, DedupByLocation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Same secret in two locations: two independent findings
	if got.UniqueSecrets != 2 {
		t.Errorf("UniqueSecrets = %d, want 2", got.UniqueSecrets)
	}

	byLoc := make(map[string]AggregatedFinding)
	for _, f := range got.Findings {
		byLoc[f.File] = f
	}

	fa, ok := byLoc["a.env"]
	if !ok {
		t.Fatal("missing finding at a.env")
	}
	if fa.Line != 1 {
		t.Errorf("Line = %d, want 1", fa.Line)
	}
	if len(fa.FoundBy) != 2 {
		t.Errorf("FoundBy = %v, want both scanners", fa.FoundBy)
	}
	if len(fa.Occurrences) != 0 {
		t.Errorf("Occurrences should be empty in location mode, got %v", fa.Occurrences)
	}

	fo, ok := byLoc["other.txt"]
	if !ok {
		t.Fatal("missing finding at other.txt")
	}
	if len(fo.FoundBy) != 1 || fo.FoundBy[0] != "trufflehog" {
		t.Errorf("FoundBy = %v, want [trufflehog]", fo.FoundBy)
	}
}

func TestAggregateEmptyResults(t *testing.T) {
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{}},
		nil,
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.TotalFindings != 0 || got.UniqueSecrets != 0 {
		t.Errorf("unexpected counts for empty results: %+v", got)
	}
}

func TestAggregateInvalidMode(t *testing.T) {
	if _, err := Aggregate(nil, "nonsense"); err == nil {
		t.Fatal("expected error for invalid dedup mode")
	}
}

func TestAggregateRedactsPrivateKeys(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA2a2rwplB\n-----END RSA PRIVATE KEY-----"
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{
			{File: "key.pem", Line: 1, Secret: pem, SecretHash: "hash-pem", RuleID: "private-key"},
		}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: "key.pem", Line: 1, Secret: pem, SecretHash: "hash-pem", RuleID: "PrivateKey"},
		}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(got.Findings) != 1 {
		t.Fatalf("got %d findings, want 1 (same value dedups)", len(got.Findings))
	}
	f := got.Findings[0]
	if f.Secret != scanner.RedactedSecret {
		t.Errorf("private key material not redacted: %q", f.Secret)
	}
	// Hash and scanner attribution survive redaction
	if f.SecretHash != "hash-pem" {
		t.Errorf("SecretHash changed by redaction: %q", f.SecretHash)
	}
	if len(f.FoundBy) != 2 {
		t.Errorf("FoundBy = %v, want both scanners", f.FoundBy)
	}
}

func TestAggregateScannerStats(t *testing.T) {
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{secretA}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{secretA, secretB}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ScannerStats["gitleaks"] != 1 {
		t.Errorf("gitleaks stats = %d, want 1", got.ScannerStats["gitleaks"])
	}
	if got.ScannerStats["trufflehog"] != 2 {
		t.Errorf("trufflehog stats = %d, want 2", got.ScannerStats["trufflehog"])
	}
}

func TestAggregateMergesVerificationStatuses(t *testing.T) {
	base := scanner.Finding{File: "a.env", Line: 1, Secret: "s3cr3t", SecretHash: "hash-v", RuleID: "r"}
	verified := base
	verified.VerificationStatus = scanner.VerificationStatusVerified
	unverified := base
	unverified.File = "b.env"
	unverified.VerificationStatus = scanner.VerificationStatusUnverified

	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{verified}},
		{ScannerName: "titus", Findings: []scanner.Finding{unverified}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.UniqueSecrets != 1 {
		t.Fatalf("UniqueSecrets = %d, want 1", got.UniqueSecrets)
	}
	if s := got.Findings[0].VerificationStatus; s != scanner.VerificationStatusVerified {
		t.Errorf("VerificationStatus = %q, want verified to outrank unverified", s)
	}
}

func TestAggregateUnknownOutranksUnverified(t *testing.T) {
	base := scanner.Finding{File: "a.env", Line: 1, Secret: "s3cr3t", SecretHash: "hash-u", RuleID: "r"}
	unknown := base
	unknown.VerificationStatus = scanner.VerificationStatusUnknown
	unverified := base
	unverified.File = "b.env"
	unverified.VerificationStatus = scanner.VerificationStatusUnverified

	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{unknown}},
		{ScannerName: "titus", Findings: []scanner.Finding{unverified}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s := got.Findings[0].VerificationStatus; s != scanner.VerificationStatusUnknown {
		t.Errorf("VerificationStatus = %q, want unknown to outrank unverified", s)
	}
}

func TestAggregateUnsetVerificationStatusIsUnverified(t *testing.T) {
	// Scanners that do not verify leave the status unset; the aggregated
	// finding still carries a defined status
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{secretA}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s := got.Findings[0].VerificationStatus; s != scanner.VerificationStatusUnverified {
		t.Errorf("VerificationStatus = %q, want unverified for an unset status", s)
	}
}

func TestAggregateSingleReporterStatusPassesThrough(t *testing.T) {
	unknown := scanner.Finding{File: "a.env", Line: 1, Secret: "s3cr3t", SecretHash: "hash-s", RuleID: "r", VerificationStatus: scanner.VerificationStatusUnknown}
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{unknown}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s := got.Findings[0].VerificationStatus; s != scanner.VerificationStatusUnknown {
		t.Errorf("VerificationStatus = %q, want the reporter's status unchanged", s)
	}
}

var (
	uriEncoded = scanner.Finding{File: ".env", Line: 1, Secret: "mongodb://admin:P%40ss@localhost:27017/shopflow", SecretHash: "hash-enc", RuleID: "MongoURI"}
	uriLiteral = scanner.Finding{File: ".env", Line: 17, Secret: "mongodb://admin:P@ss@localhost:27017/shopflow", SecretHash: "hash-lit", RuleID: "MongoURI"}
)

func TestAggregateMergesEquivalentURIEncodings(t *testing.T) {
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{uriEncoded}},
		{ScannerName: "titus", Findings: []scanner.Finding{uriLiteral}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Encoded and literal forms of one URI are one secret after
	// normalization: a single aggregated finding credits both scanners
	if got.UniqueSecrets != 1 {
		t.Fatalf("UniqueSecrets = %d, want 1", got.UniqueSecrets)
	}
	f := got.Findings[0]
	if !contains(f.FoundBy, "trufflehog") || !contains(f.FoundBy, "titus") {
		t.Errorf("FoundBy = %v, want both trufflehog and titus", f.FoundBy)
	}
	if len(f.Occurrences) != 2 {
		t.Errorf("Occurrences = %v, want 2 locations", f.Occurrences)
	}
}

func TestAggregateByteIdenticalValuesStillMerge(t *testing.T) {
	a := scanner.Finding{File: "a.env", Line: 1, Secret: "sk_live_abc", SecretHash: "hash-same", RuleID: "Stripe"}
	b := scanner.Finding{File: "b.env", Line: 5, Secret: "sk_live_abc", SecretHash: "hash-same", RuleID: "Stripe"}
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{a}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{b}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.UniqueSecrets != 1 {
		t.Fatalf("UniqueSecrets = %d, want 1", got.UniqueSecrets)
	}
	if f := got.Findings[0]; len(f.FoundBy) != 2 {
		t.Errorf("FoundBy = %v, want both scanners", f.FoundBy)
	}
}

func TestAggregateDistinctValuesStayDistinct(t *testing.T) {
	one := scanner.Finding{File: "a.env", Line: 1, Secret: "mongodb://u:P%40ss@h/one", SecretHash: "hash-one", RuleID: "r"}
	two := scanner.Finding{File: "a.env", Line: 2, Secret: "mongodb://u:P@ss@h/two", SecretHash: "hash-two", RuleID: "r"}
	enc := scanner.Finding{File: "a.env", Line: 3, Secret: "P%40ss", SecretHash: "hash-enc2", RuleID: "r"}
	lit := scanner.Finding{File: "a.env", Line: 4, Secret: "P@ss", SecretHash: "hash-lit2", RuleID: "r"}
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{one, enc}},
		{ScannerName: "titus", Findings: []scanner.Finding{two, lit}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Values that differ after normalization stay distinct, including
	// percent-encoded values that are not URI-shaped (no "://")
	if got.UniqueSecrets != 4 {
		t.Fatalf("UniqueSecrets = %d, want 4", got.UniqueSecrets)
	}
}

func TestAggregateByLocationUnaffectedByNormalizedIndex(t *testing.T) {
	// Same secret reported on two different lines: two independent
	// findings even though the encoded and literal values normalize equal
	encoded := uriEncoded
	literal := uriLiteral
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{encoded}},
		{ScannerName: "titus", Findings: []scanner.Finding{literal}},
	}, DedupByLocation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.UniqueSecrets != 2 {
		t.Fatalf("UniqueSecrets = %d, want 2 separate findings", got.UniqueSecrets)
	}
	for _, f := range got.Findings {
		if len(f.FoundBy) != 1 {
			t.Errorf("FoundBy = %v, want a single scanner per location", f.FoundBy)
		}
	}

	// Equivalent-but-not-identical values on the same line also stay
	// separate: location mode keys on the exact hash only
	gotSameLine, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{{File: ".env", Line: 17, Secret: uriEncoded.Secret, SecretHash: "hash-enc", RuleID: "r"}}},
		{ScannerName: "titus", Findings: []scanner.Finding{{File: ".env", Line: 17, Secret: uriLiteral.Secret, SecretHash: "hash-lit", RuleID: "r"}}},
	}, DedupByLocation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotSameLine.UniqueSecrets != 2 {
		t.Errorf("UniqueSecrets = %d, want 2 (no normalized merging in location mode)", gotSameLine.UniqueSecrets)
	}
}

func TestAggregateMergesTriageDecisions(t *testing.T) {
	for _, mode := range []string{DedupByValue, DedupByLocation} {
		t.Run(mode, func(t *testing.T) {
			first := scanner.Finding{
				File: "a.env", Line: 1, Secret: "dummy-value", SecretHash: "hash-triage",
				VerificationStatus: scanner.VerificationStatusUnknown,
				Triage: []scanner.TriageDecision{
					{ClassifierID: "first", Reason: "first reason"},
					{ClassifierID: "shared", Reason: "shared reason"},
				},
			}
			second := scanner.Finding{
				File: "a.env", Line: 1, Secret: "dummy-value", SecretHash: "hash-triage",
				VerificationStatus: scanner.VerificationStatusVerified,
				Triage: []scanner.TriageDecision{
					{ClassifierID: "first", Reason: "first reason"},
					{ClassifierID: "second", Reason: "second reason"},
				},
			}
			firstOriginal := append([]scanner.TriageDecision(nil), first.Triage...)
			secondOriginal := append([]scanner.TriageDecision(nil), second.Triage...)
			got, err := Aggregate([]*scanner.ScanResult{
				{ScannerName: "first-scanner", Findings: []scanner.Finding{first}},
				{ScannerName: "second-scanner", Findings: []scanner.Finding{second}},
			}, mode)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.TotalFindings != 2 || got.UniqueSecrets != 1 || len(got.Findings) != 1 {
				t.Fatalf("unexpected aggregate counts: %+v", got)
			}
			want := []scanner.TriageDecision{
				{ClassifierID: "first", Reason: "first reason"},
				{ClassifierID: "shared", Reason: "shared reason"},
				{ClassifierID: "second", Reason: "second reason"},
			}
			if !slices.Equal(got.Findings[0].Triage, want) {
				t.Errorf("Triage = %+v, want %+v", got.Findings[0].Triage, want)
			}
			if got.Findings[0].VerificationStatus != scanner.VerificationStatusVerified {
				t.Errorf("VerificationStatus = %q, want verified", got.Findings[0].VerificationStatus)
			}
			if !slices.Equal(first.Triage, firstOriginal) || !slices.Equal(second.Triage, secondOriginal) {
				t.Error("aggregation mutated input triage decisions")
			}
		})
	}
}

func TestAggregateOmitsEmptyTriageMetadata(t *testing.T) {
	for _, mode := range []string{DedupByValue, DedupByLocation} {
		t.Run(mode, func(t *testing.T) {
			got, err := Aggregate([]*scanner.ScanResult{
				{ScannerName: "gitleaks", Findings: []scanner.Finding{{File: "a.env", Line: 1, Secret: "dummy-value", SecretHash: "hash-empty"}}},
			}, mode)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Findings[0].Triage != nil {
				t.Errorf("Triage = %+v, want nil", got.Findings[0].Triage)
			}
			encoded, err := json.Marshal(got.Findings[0])
			if err != nil {
				t.Fatalf("failed to marshal finding: %v", err)
			}
			if strings.Contains(string(encoded), "Triage") {
				t.Errorf("JSON contains empty triage metadata: %s", encoded)
			}
		})
	}
}
