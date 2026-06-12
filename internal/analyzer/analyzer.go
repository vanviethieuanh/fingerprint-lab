package analyzer

import (
	"encoding/json"
	"sort"
	"strings"

	"fingerprint-lab/internal/report"
	"fingerprint-lab/internal/storage"
)

type ProfileObservation struct {
	Profile     storage.Profile
	Observation storage.Observation
}

type observationData struct {
	HTTP    httpData       `json:"http"`
	TLS     map[string]any `json:"tls"`
	Browser map[string]any `json:"browser"`
}

type httpData struct {
	Protocol  string              `json:"protocol"`
	Headers   map[string][]string `json:"headers"`
	UserAgent string              `json:"user_agent"`
}

type analysisResult struct {
	match  report.Match
	issues []report.Issue
}

func Analyze(client storage.Observation, profiles []ProfileObservation) (report.Report, error) {
	result := report.Report{
		ObservationID: client.ID,
		RankedMatches: []report.Match{},
		Issues:        []report.Issue{},
	}

	clientData, err := decodeObservation(client)
	if err != nil {
		return result, err
	}

	if len(profiles) == 0 {
		result.Issues = append(result.Issues, report.Issue{
			Category: "profile",
			Severity: "high",
			Field:    "profiles",
			Message:  "No browser profiles have been recorded yet.",
		})
		return result, nil
	}

	results := make([]analysisResult, 0, len(profiles))
	for _, profile := range profiles {
		profileData, err := decodeObservation(profile.Observation)
		if err != nil {
			return result, err
		}

		issues, penalty := compare(clientData, profileData)
		similarity := clampSimilarity(100 - penalty)
		results = append(results, analysisResult{
			match: report.Match{
				ProfileID:  profile.Profile.ID,
				Label:      profileLabel(profile),
				Similarity: similarity,
			},
			issues: issues,
		})
	}

	sort.SliceStable(results, func(i, j int) bool {
		return results[i].match.Similarity > results[j].match.Similarity
	})

	for _, candidate := range results {
		result.RankedMatches = append(result.RankedMatches, candidate.match)
	}
	result.BestMatch = &results[0].match
	result.Issues = results[0].issues

	return result, nil
}

func compare(client, profile observationData) ([]report.Issue, int) {
	var issues []report.Issue
	penalty := 0

	add := func(issue report.Issue, weight int) {
		issues = append(issues, issue)
		penalty += weight
	}

	if client.HTTP.Protocol != profile.HTTP.Protocol {
		add(report.Issue{
			Category: "http",
			Severity: "high",
			Field:    "protocol",
			Expected: profile.HTTP.Protocol,
			Actual:   client.HTTP.Protocol,
			Message:  "HTTP protocol differs from the closest browser profile.",
		}, 15)
	}

	clientUA := client.HTTP.UserAgent
	profileUA := profile.HTTP.UserAgent
	if clientUA != "" && profileUA != "" && browserFamily(clientUA) != browserFamily(profileUA) {
		add(report.Issue{
			Category: "http",
			Severity: "medium",
			Field:    "user_agent",
			Expected: profileUA,
			Actual:   clientUA,
			Message:  "User-Agent browser family differs from the closest browser profile.",
		}, 12)
	}

	clientHeaders := normalizeHeaders(client.HTTP.Headers)
	profileHeaders := normalizeHeaders(profile.HTTP.Headers)
	compareHeaderPresence(&issues, &penalty, clientHeaders, profileHeaders, "accept-language", "medium", 8)
	compareHeaderPresence(&issues, &penalty, clientHeaders, profileHeaders, "sec-ch-ua", "medium", 8)
	compareHeaderPresence(&issues, &penalty, clientHeaders, profileHeaders, "sec-fetch-site", "low", 4)
	compareHeaderPresence(&issues, &penalty, clientHeaders, profileHeaders, "sec-fetch-mode", "low", 4)
	compareHeaderValue(&issues, &penalty, clientHeaders, profileHeaders, "accept", "low", 3)

	clientTLSPresent := boolValue(client.TLS, "present")
	profileTLSPresent := boolValue(profile.TLS, "present")
	if clientTLSPresent != profileTLSPresent {
		add(report.Issue{
			Category: "tls",
			Severity: "high",
			Field:    "present",
			Expected: profileTLSPresent,
			Actual:   clientTLSPresent,
			Message:  "TLS usage differs from the closest browser profile.",
		}, 20)
	}

	if clientTLSPresent && profileTLSPresent {
		compareTLSString(&issues, &penalty, client.TLS, profile.TLS, "version", "high", 15)
		compareTLSString(&issues, &penalty, client.TLS, profile.TLS, "negotiated_protocol", "medium", 8)
		compareTLSString(&issues, &penalty, client.TLS, profile.TLS, "cipher_suite", "medium", 8)
	}

	return issues, penalty
}

func compareHeaderPresence(issues *[]report.Issue, penalty *int, client, profile map[string][]string, name, severity string, weight int) {
	profileValue, profileHas := profile[name]
	_, clientHas := client[name]
	if !profileHas || clientHas {
		return
	}

	*issues = append(*issues, report.Issue{
		Category: "http",
		Severity: severity,
		Field:    "headers." + name,
		Expected: profileValue,
		Actual:   nil,
		Message:  "Browser profile includes a header that the client request is missing.",
	})
	*penalty += weight
}

func compareHeaderValue(issues *[]report.Issue, penalty *int, client, profile map[string][]string, name, severity string, weight int) {
	clientValue, clientHas := client[name]
	profileValue, profileHas := profile[name]
	if !clientHas || !profileHas || strings.Join(clientValue, "\n") == strings.Join(profileValue, "\n") {
		return
	}

	*issues = append(*issues, report.Issue{
		Category: "http",
		Severity: severity,
		Field:    "headers." + name,
		Expected: profileValue,
		Actual:   clientValue,
		Message:  "Header value differs from the closest browser profile.",
	})
	*penalty += weight
}

func compareTLSString(issues *[]report.Issue, penalty *int, client, profile map[string]any, field, severity string, weight int) {
	clientValue := stringValue(client, field)
	profileValue := stringValue(profile, field)
	if clientValue == profileValue {
		return
	}

	*issues = append(*issues, report.Issue{
		Category: "tls",
		Severity: severity,
		Field:    field,
		Expected: profileValue,
		Actual:   clientValue,
		Message:  "TLS field differs from the closest browser profile.",
	})
	*penalty += weight
}

func decodeObservation(observation storage.Observation) (observationData, error) {
	var data observationData
	if err := json.Unmarshal(observation.Data, &data); err != nil {
		return data, err
	}
	if data.HTTP.Headers == nil {
		data.HTTP.Headers = map[string][]string{}
	}
	if data.TLS == nil {
		data.TLS = map[string]any{"present": false}
	}
	return data, nil
}

func normalizeHeaders(headers map[string][]string) map[string][]string {
	normalized := make(map[string][]string, len(headers))
	for name, value := range headers {
		normalized[strings.ToLower(name)] = value
	}
	return normalized
}

func browserFamily(userAgent string) string {
	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "edg/"):
		return "edge"
	case strings.Contains(ua, "firefox/"):
		return "firefox"
	case strings.Contains(ua, "chrome/") || strings.Contains(ua, "chromium/"):
		return "chrome"
	case strings.Contains(ua, "safari/"):
		return "safari"
	default:
		return strings.TrimSpace(ua)
	}
}

func profileLabel(profile ProfileObservation) string {
	if profile.Observation.Label != "" {
		return profile.Observation.Label
	}
	if profile.Profile.BrowserName == "" {
		return profile.Profile.ID
	}
	if profile.Profile.BrowserVersion == "" {
		return profile.Profile.BrowserName
	}
	return profile.Profile.BrowserName + " " + profile.Profile.BrowserVersion
}

func boolValue(values map[string]any, key string) bool {
	value, ok := values[key].(bool)
	return ok && value
}

func stringValue(values map[string]any, key string) string {
	value, ok := values[key].(string)
	if !ok {
		return ""
	}
	return value
}

func clampSimilarity(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}
