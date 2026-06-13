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
	HTTP        httpData            `json:"http"`
	TLS         map[string]any      `json:"tls"`
	Browser     map[string]any      `json:"browser"`
	ClientHello map[string]any      `json:"clienthello,omitempty"`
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

		cmp := compare(clientData, profileData)
		penalty := cmp.tlsPenalty + cmp.httpPenalty
		similarity := clampSimilarity(100 - penalty)
		results = append(results, analysisResult{
			match: report.Match{
				ProfileID:      profile.Profile.ID,
				Label:          profileLabel(profile),
				Similarity:     similarity,
				TLSSimilarity:  clampSimilarity(100 - cmp.tlsPenalty),
				HTTPSimilarity: clampSimilarity(100 - cmp.httpPenalty),
			},
			issues: cmp.issues,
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

type compareResult struct {
	issues         []report.Issue
	tlsPenalty     int
	httpPenalty    int
}

func compare(client, profile observationData) compareResult {
	var res compareResult

	addHTTP := func(issue report.Issue, weight int) {
		res.issues = append(res.issues, issue)
		res.httpPenalty += weight
	}
	addTLS := func(issue report.Issue, weight int) {
		res.issues = append(res.issues, issue)
		res.tlsPenalty += weight
	}

	if client.HTTP.Protocol != profile.HTTP.Protocol {
		addHTTP(report.Issue{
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
	if clientName := knownNonBrowserClient(clientUA); clientName != "" {
		addHTTP(report.Issue{
			Category: "http",
			Severity: "medium",
			Field:    "user_agent",
			Actual:   clientUA,
			Message:  "User-Agent identifies the request as " + clientName + " rather than a browser.",
		}, 10)
	} else if clientUA != "" && profileUA != "" && browserFamily(clientUA) != browserFamily(profileUA) {
		addHTTP(report.Issue{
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
	for _, header := range browserHeaderChecks {
		compareHeaderPresence(&res.issues, &res.httpPenalty, clientHeaders, profileHeaders, header.name, header.severity, header.weight)
	}
	for _, header := range selectedHeaderValueChecks {
		compareHeaderValue(&res.issues, &res.httpPenalty, clientHeaders, profileHeaders, header.name, header.severity, header.weight)
	}
	for _, name := range browserOnlyHeaderNames(profileHeaders) {
		if _, clientHas := clientHeaders[name]; !clientHas {
			compareHeaderPresence(&res.issues, &res.httpPenalty, clientHeaders, profileHeaders, name, "low", 2)
		}
	}
	for _, name := range unexpectedClientHeaderNames(clientHeaders, profileHeaders) {
		res.issues = append(res.issues, report.Issue{
			Category: "http",
			Severity: "low",
			Field:    "headers." + name,
			Actual:   clientHeaders[name],
			Message:  "Client sent a header that is not present in the closest browser profile.",
		})
		res.httpPenalty += 1
	}

	clientTLSPresent := boolValue(client.TLS, "present")
	profileTLSPresent := boolValue(profile.TLS, "present")
	if clientTLSPresent != profileTLSPresent {
		addTLS(report.Issue{
			Category: "tls",
			Severity: "high",
			Field:    "present",
			Expected: profileTLSPresent,
			Actual:   clientTLSPresent,
			Message:  "TLS usage differs from the closest browser profile.",
		}, 20)
	}

	if clientTLSPresent && profileTLSPresent {
		compareTLSString(&res.issues, &res.tlsPenalty, client.TLS, profile.TLS, "version", "high", 15)
		compareTLSString(&res.issues, &res.tlsPenalty, client.TLS, profile.TLS, "negotiated_protocol", "medium", 8)
		compareTLSString(&res.issues, &res.tlsPenalty, client.TLS, profile.TLS, "cipher_suite", "medium", 8)
		compareTLSBool(&res.issues, &res.tlsPenalty, client.TLS, profile.TLS, "did_resume", "low", 2)
	}

	// Compare ClientHello data (JA3 fingerprint) if available
	compareClientHello(&res.issues, &res.tlsPenalty, client.ClientHello, profile.ClientHello)

	addTLSAvailabilityIssues(&res.issues, client.TLS, profile.TLS)

	return res
}

type headerCheck struct {
	name     string
	severity string
	weight   int
}

var browserHeaderChecks = []headerCheck{
	{name: "accept-language", severity: "medium", weight: 8},
	{name: "sec-ch-ua", severity: "medium", weight: 8},
	{name: "sec-ch-ua-mobile", severity: "low", weight: 3},
	{name: "sec-ch-ua-platform", severity: "low", weight: 3},
	{name: "sec-fetch-dest", severity: "low", weight: 4},
	{name: "sec-fetch-mode", severity: "low", weight: 4},
	{name: "sec-fetch-site", severity: "low", weight: 4},
	{name: "sec-fetch-user", severity: "low", weight: 3},
	{name: "upgrade-insecure-requests", severity: "low", weight: 3},
}

var selectedHeaderValueChecks = []headerCheck{
	{name: "accept", severity: "low", weight: 3},
	{name: "accept-language", severity: "low", weight: 3},
	{name: "sec-fetch-dest", severity: "low", weight: 2},
	{name: "sec-fetch-mode", severity: "low", weight: 2},
	{name: "sec-fetch-site", severity: "low", weight: 2},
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

func compareTLSBool(issues *[]report.Issue, penalty *int, client, profile map[string]any, field, severity string, weight int) {
	clientValue, clientOK := client[field].(bool)
	profileValue, profileOK := profile[field].(bool)
	if !clientOK || !profileOK || clientValue == profileValue {
		return
	}

	*issues = append(*issues, report.Issue{
		Category: "tls",
		Severity: severity,
		Field:    field,
		Expected: profileValue,
		Actual:   clientValue,
		Message:  "TLS boolean field differs from the closest browser profile.",
	})
	*penalty += weight
}

func addTLSAvailabilityIssues(issues *[]report.Issue, client, profile map[string]any) {
	if boolValue(client, "present") || boolValue(profile, "present") {
		// JA3 is now available via ClientHello capture, so we don't warn about it anymore
	}

	if stringValue(client, "negotiated_protocol") == "h2" || stringValue(profile, "negotiated_protocol") == "h2" {
		*issues = append(*issues, report.Issue{
			Category: "http2",
			Severity: "info",
			Field:    "settings",
			Message:  "HTTP/2 SETTINGS are unavailable in the current collector and require a lower-level HTTP/2 capture path.",
		})
	}
}

func compareClientHello(issues *[]report.Issue, penalty *int, client, profile map[string]any) {
	// If both client and profile have ClientHello data, compare JA3 fingerprints
	if client == nil || profile == nil {
		// One of them doesn't have ClientHello data
		if client != nil && profile == nil {
			*issues = append(*issues, report.Issue{
				Category: "tls",
				Severity: "info",
				Field:    "ja3",
				Message:  "Browser profile does not have JA3 fingerprint data (captured before JA3 implementation).",
			})
		}
		return
	}

	clientJA3 := stringValue(client, "ja3_hash")
	profileJA3 := stringValue(profile, "ja3_hash")

	if clientJA3 == "" && profileJA3 == "" {
		// Neither has JA3 data, skip
		return
	}

	if clientJA3 == "" || profileJA3 == "" {
		// One has JA3 data but not the other
		if clientJA3 == "" {
			*issues = append(*issues, report.Issue{
				Category: "tls",
				Severity: "high",
				Field:    "ja3",
				Expected: profileJA3,
				Actual:   "(unavailable)",
				Message:  "Client request does not include JA3 fingerprint (no TLS connection detected).",
			})
			*penalty += 25
		}
		return
	}

	// Both have JA3 data, compare them
	if clientJA3 != profileJA3 {
		clientJA3Str := stringValue(client, "ja3_string")
		profileJA3Str := stringValue(profile, "ja3_string")

		*issues = append(*issues, report.Issue{
			Category: "tls",
			Severity: "high",
			Field:    "ja3",
			Expected: profileJA3Str,
			Actual:   clientJA3Str,
			Message:  "JA3 fingerprint differs from the closest browser profile.",
		})
		*penalty += 25
	}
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

func browserOnlyHeaderNames(profileHeaders map[string][]string) []string {
	var names []string
	for name := range profileHeaders {
		if isBrowserSignalHeader(name) && !configuredHeaderCheck(name, browserHeaderChecks) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func unexpectedClientHeaderNames(clientHeaders, profileHeaders map[string][]string) []string {
	var names []string
	for name := range clientHeaders {
		if _, profileHas := profileHeaders[name]; profileHas || ignoredExtraHeader(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func configuredHeaderCheck(name string, checks []headerCheck) bool {
	for _, check := range checks {
		if check.name == name {
			return true
		}
	}
	return false
}

func isBrowserSignalHeader(name string) bool {
	return strings.HasPrefix(name, "sec-") || name == "accept-language" || name == "upgrade-insecure-requests"
}

func ignoredExtraHeader(name string) bool {
	switch name {
	case "accept", "accept-encoding", "connection", "content-length", "host", "user-agent":
		return true
	default:
		return false
	}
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

func knownNonBrowserClient(userAgent string) string {
	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "python-requests"):
		return "python-requests"
	case strings.Contains(ua, "scrapy"):
		return "Scrapy"
	case strings.Contains(ua, "curl/"):
		return "curl"
	case strings.Contains(ua, "wget/"):
		return "wget"
	case strings.Contains(ua, "go-http-client"):
		return "Go HTTP client"
	case strings.Contains(ua, "httpx"):
		return "httpx"
	case strings.Contains(ua, "aiohttp"):
		return "aiohttp"
	default:
		return ""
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
