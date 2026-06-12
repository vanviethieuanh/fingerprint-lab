package analyzer

import (
	"encoding/json"
	"slices"
	"testing"

	"fingerprint-lab/internal/storage"
)

func TestAnalyzeRanksClosestProfile(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"python-requests/2.32","headers":{"Accept":["*/*"]}},"tls":{"present":false}}`),
	}
	chrome := ProfileObservation{
		Profile: storage.Profile{ID: "profile_chrome", BrowserName: "Chrome", BrowserVersion: "137"},
		Observation: storage.Observation{
			Label: "Chrome 137",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{"Accept":["text/html"],"Accept-Language":["en-US"],"Sec-Ch-Ua":["Chromium"],"Sec-Fetch-Site":["none"]}},"tls":{"present":true,"version":"TLS 1.3","negotiated_protocol":"h2","cipher_suite":"TLS_AES_128_GCM_SHA256"}}`),
		},
	}
	requestsLike := ProfileObservation{
		Profile: storage.Profile{ID: "profile_requests", BrowserName: "Unknown"},
		Observation: storage.Observation{
			Label: "Requests-like",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"python-requests/2.31","headers":{"Accept":["*/*"]}},"tls":{"present":false}}`),
		},
	}

	report, err := Analyze(client, []ProfileObservation{chrome, requestsLike})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if report.BestMatch == nil {
		t.Fatal("expected best match")
	}
	if report.BestMatch.ProfileID != "profile_requests" {
		t.Fatalf("best profile = %q, want profile_requests", report.BestMatch.ProfileID)
	}
	if len(report.RankedMatches) != 2 {
		t.Fatalf("ranked matches length = %d, want 2", len(report.RankedMatches))
	}
	if report.RankedMatches[0].Similarity <= report.RankedMatches[1].Similarity {
		t.Fatalf("ranked similarities = %+v, want descending closest match", report.RankedMatches)
	}
}

func TestAnalyzeReportsNoProfiles(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{},"tls":{"present":false}}`),
	}

	report, err := Analyze(client, nil)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if report.BestMatch != nil {
		t.Fatal("expected no best match")
	}
	if len(report.Issues) != 1 {
		t.Fatalf("issues length = %d, want 1", len(report.Issues))
	}
	if report.Issues[0].Category != "profile" {
		t.Fatalf("issue category = %q, want profile", report.Issues[0].Category)
	}
}

func TestAnalyzeReportsHTTPClientDifferences(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"python-requests/2.32","headers":{"Accept":["*/*"],"X-Scrapy-Request":["1"]}},"tls":{"present":false}}`),
	}
	profile := ProfileObservation{
		Profile: storage.Profile{ID: "profile_chrome", BrowserName: "Chrome", BrowserVersion: "137"},
		Observation: storage.Observation{
			Label: "Chrome 137",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{"Accept":["text/html"],"Accept-Language":["en-US"],"Sec-Ch-Ua":["Chromium"],"Sec-Ch-Ua-Platform":["macOS"],"Sec-Fetch-Dest":["document"],"Sec-Fetch-Mode":["navigate"],"Upgrade-Insecure-Requests":["1"]}},"tls":{"present":false}}`),
		},
	}

	report, err := Analyze(client, []ProfileObservation{profile})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	fields := map[string]bool{}
	for _, issue := range report.Issues {
		fields[issue.Field] = true
	}
	for _, field := range []string{"user_agent", "headers.sec-ch-ua", "headers.sec-ch-ua-platform", "headers.sec-fetch-dest", "headers.upgrade-insecure-requests", "headers.x-scrapy-request"} {
		if !fields[field] {
			t.Fatalf("expected issue field %q in %+v", field, report.Issues)
		}
	}
}

func TestAnalyzeReportsTLSDifferencesAndLimits(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{"protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{}},"tls":{"present":true,"version":"TLS 1.2","negotiated_protocol":"http/1.1","cipher_suite":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","did_resume":true}}`),
	}
	profile := ProfileObservation{
		Profile: storage.Profile{ID: "profile_chrome", BrowserName: "Chrome", BrowserVersion: "137"},
		Observation: storage.Observation{
			Label: "Chrome 137",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{}},"tls":{"present":true,"version":"TLS 1.3","negotiated_protocol":"h2","cipher_suite":"TLS_AES_128_GCM_SHA256","did_resume":false}}`),
		},
	}

	report, err := Analyze(client, []ProfileObservation{profile})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	fields := map[string]bool{}
	for _, issue := range report.Issues {
		fields[issue.Category+"."+issue.Field] = true
	}
	// Note: tls.ja3 is only reported if ClientHello data is available
	// Since these test observations don't have ClientHello data, we don't expect tls.ja3
	for _, field := range []string{"tls.version", "tls.negotiated_protocol", "tls.cipher_suite", "tls.did_resume", "http2.settings"} {
		if !fields[field] {
			t.Fatalf("expected issue field %q in %+v", field, report.Issues)
		}
	}
}

func TestReportJSONShapeIsStable(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"python-requests/2.32","headers":{"Accept":["*/*"]}},"tls":{"present":false}}`),
	}
	profile := ProfileObservation{
		Profile: storage.Profile{ID: "profile_chrome", BrowserName: "Chrome", BrowserVersion: "137"},
		Observation: storage.Observation{
			Label: "Chrome 137",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{"Accept":["text/html"],"Accept-Language":["en-US"],"Sec-Ch-Ua":["Chromium"]}},"tls":{"present":true,"version":"TLS 1.3","negotiated_protocol":"h2","cipher_suite":"TLS_AES_128_GCM_SHA256"}}`),
		},
	}

	report, err := Analyze(client, []ProfileObservation{profile})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	for _, key := range []string{"observation_id", "best_match", "ranked_matches", "issues"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("missing top-level report key %q in %s", key, raw)
		}
	}

	bestMatch, ok := decoded["best_match"].(map[string]any)
	if !ok {
		t.Fatalf("best_match has type %T", decoded["best_match"])
	}
	for _, key := range []string{"profile_id", "label", "similarity"} {
		if _, ok := bestMatch[key]; !ok {
			t.Fatalf("missing best_match key %q in %v", key, bestMatch)
		}
	}

	issues, ok := decoded["issues"].([]any)
	if !ok || len(issues) == 0 {
		t.Fatalf("issues = %T/%v, want non-empty array", decoded["issues"], decoded["issues"])
	}
	issue, ok := issues[0].(map[string]any)
	if !ok {
		t.Fatalf("first issue has type %T", issues[0])
	}
	for _, key := range []string{"category", "severity", "field", "message"} {
		if _, ok := issue[key]; !ok {
			t.Fatalf("missing issue key %q in %v", key, issue)
		}
	}
}

func TestReportRegressionForObviousClientMismatch(t *testing.T) {
	t.Parallel()

	client := storage.Observation{
		ID:   "obs_client",
		Data: json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"curl/8.7.1","headers":{"Accept":["*/*"]}},"tls":{"present":false}}`),
	}
	profile := ProfileObservation{
		Profile: storage.Profile{ID: "profile_chrome", BrowserName: "Chrome", BrowserVersion: "137"},
		Observation: storage.Observation{
			Label: "Chrome 137",
			Data:  json.RawMessage(`{"http":{"protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{"Accept":["text/html"],"Accept-Language":["en-US"],"Sec-Ch-Ua":["Chromium"],"Sec-Fetch-Mode":["navigate"]}},"tls":{"present":true,"version":"TLS 1.3","negotiated_protocol":"h2","cipher_suite":"TLS_AES_128_GCM_SHA256"}}`),
		},
	}

	report, err := Analyze(client, []ProfileObservation{profile})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if report.BestMatch == nil {
		t.Fatal("expected best match")
	}
	if report.BestMatch.ProfileID != "profile_chrome" {
		t.Fatalf("profile id = %q, want profile_chrome", report.BestMatch.ProfileID)
	}
	if report.BestMatch.Similarity >= 70 {
		t.Fatalf("similarity = %d, want below 70 for obvious mismatch", report.BestMatch.Similarity)
	}

	fields := make([]string, 0, len(report.Issues))
	for _, issue := range report.Issues {
		fields = append(fields, issue.Category+"."+issue.Field)
	}
	for _, expected := range []string{"http.protocol", "http.user_agent", "http.headers.accept-language", "http.headers.sec-ch-ua", "http.headers.sec-fetch-mode", "tls.present"} {
		if !slices.Contains(fields, expected) {
			t.Fatalf("missing issue %q in %v", expected, fields)
		}
	}
}
