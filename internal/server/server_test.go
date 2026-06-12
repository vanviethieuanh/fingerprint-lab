package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"fingerprint-lab/internal/storage"
)

func TestCreateProfileCapturesBrowserObservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	userAgent := "Mozilla/5.0 AppleWebKit/537.36 Chrome/137.0.0.0 Safari/537.36"
	body := []byte(`{
  "browser": {
    "user_agent": "` + userAgent + `",
    "language": "en-US",
    "platform": "MacIntel"
  }
}`)
	req := httptest.NewRequest(http.MethodPost, "/api/profiles", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	var response struct {
		Status        string          `json:"status"`
		ObservationID string          `json:"observation_id"`
		Profile       storage.Profile `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if response.Status != "captured" {
		t.Fatalf("status = %q, want captured", response.Status)
	}
	if response.Profile.BrowserName != "Chrome" {
		t.Fatalf("browser name = %q, want Chrome", response.Profile.BrowserName)
	}
	if response.Profile.Platform != "MacIntel" {
		t.Fatalf("platform = %q, want MacIntel", response.Profile.Platform)
	}

	observation, err := store.GetObservation(ctx, response.ObservationID)
	if err != nil {
		t.Fatalf("get observation: %v", err)
	}
	if observation.Kind != "browser_profile" {
		t.Fatalf("kind = %q, want browser_profile", observation.Kind)
	}

	var data map[string]any
	if err := json.Unmarshal(observation.Data, &data); err != nil {
		t.Fatalf("unmarshal observation data: %v", err)
	}
	if data["browser"] == nil {
		t.Fatal("expected browser data")
	}
	httpData, ok := data["http"].(map[string]any)
	if !ok {
		t.Fatal("expected http data")
	}
	if httpData["user_agent"] != userAgent {
		t.Fatalf("http user_agent = %v, want %q", httpData["user_agent"], userAgent)
	}
}

func TestListProfiles(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{Kind: "browser_profile"}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	if err := store.CreateProfile(ctx, &storage.Profile{ObservationID: observation.ID, BrowserName: "Firefox"}); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/profiles", nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var response struct {
		Profiles []storage.Profile `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(response.Profiles) != 1 {
		t.Fatalf("profiles length = %d, want 1", len(response.Profiles))
	}
	if response.Profiles[0].BrowserName != "Firefox" {
		t.Fatalf("browser name = %q, want Firefox", response.Profiles[0].BrowserName)
	}
}

func TestDeleteProfile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{Kind: "browser_profile"}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	profile := &storage.Profile{ObservationID: observation.ID, BrowserName: "Safari"}
	if err := store.CreateProfile(ctx, profile); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/profiles/"+profile.ID, nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	profiles, err := store.ListProfiles(ctx)
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	if len(profiles) != 0 {
		t.Fatalf("profiles length = %d, want 0", len(profiles))
	}
}

func TestDeleteProfileNotFound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	req := httptest.NewRequest(http.MethodDelete, "/api/profiles/profile_missing", nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestCreateProfileRejectsInvalidJSON(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/profiles", bytes.NewReader([]byte(`{"browser":`)))
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestHomeProfileShowsCaptureScheme(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{
		Kind: "browser_profile",
		Data: json.RawMessage(`{"http":{},"tls":{"present":true}}`),
	}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	if err := store.CreateProfile(ctx, &storage.Profile{ObservationID: observation.ID, BrowserName: "Chrome"}); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "HTTPS capture") {
		t.Fatalf("home page does not contain HTTPS capture badge: %s", rec.Body.String())
	}
}

func TestGateCapturesObservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	req := httptest.NewRequest(http.MethodGet, "/gate?x=1", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("User-Agent", "fp-test")
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var response struct {
		Status        string `json:"status"`
		ObservationID string `json:"observation_id"`
		ReportID      string `json:"report_id"`
		Report        struct {
			ObservationID string `json:"observation_id"`
			Issues        []struct {
				Category string `json:"category"`
			} `json:"issues"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if response.Status != "captured" {
		t.Fatalf("status = %q, want captured", response.Status)
	}
	if response.ObservationID == "" {
		t.Fatal("expected observation id")
	}
	if response.ReportID == "" {
		t.Fatal("expected report id")
	}
	if response.Report.ObservationID != response.ObservationID {
		t.Fatalf("report observation id = %q, want %q", response.Report.ObservationID, response.ObservationID)
	}
	if len(response.Report.Issues) != 1 || response.Report.Issues[0].Category != "profile" {
		t.Fatalf("expected no-profile issue, got %+v", response.Report.Issues)
	}

	observation, err := store.GetObservation(ctx, response.ObservationID)
	if err != nil {
		t.Fatalf("get observation: %v", err)
	}
	if observation.Kind != "client_request" {
		t.Fatalf("kind = %q, want client_request", observation.Kind)
	}
	if observation.UserAgent != "fp-test" {
		t.Fatalf("user agent = %q, want fp-test", observation.UserAgent)
	}

	reports, err := store.ListReportsForObservation(ctx, response.ObservationID)
	if err != nil {
		t.Fatalf("list reports: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("reports length = %d, want 1", len(reports))
	}
}

func TestGetReport(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{Kind: "client_request"}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	report := &storage.Report{
		ObservationID: observation.ID,
		Similarity:    92,
		Data:          json.RawMessage(`{"observation_id":"` + observation.ID + `","ranked_matches":[],"issues":[]}`),
	}
	if err := store.CreateReport(ctx, report); err != nil {
		t.Fatalf("create report: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/reports/"+report.ID, nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var response struct {
		ID            string `json:"id"`
		ObservationID string `json:"observation_id"`
		Similarity    int    `json:"similarity"`
		Report        struct {
			ObservationID string `json:"observation_id"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if response.ID != report.ID {
		t.Fatalf("id = %q, want %q", response.ID, report.ID)
	}
	if response.ObservationID != observation.ID || response.Report.ObservationID != observation.ID {
		t.Fatalf("observation IDs = %q/%q, want %q", response.ObservationID, response.Report.ObservationID, observation.ID)
	}
	if response.Similarity != 92 {
		t.Fatalf("similarity = %d, want 92", response.Similarity)
	}
}

func TestGetReportNotFound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/reports/report_missing", nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestHomeReportTitleIncludesClientAndBrowser(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{
		Kind:      "client_request",
		UserAgent: "python-requests/2.32",
	}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	profileObservation := &storage.Observation{Kind: "browser_profile"}
	if err := store.CreateObservation(ctx, profileObservation); err != nil {
		t.Fatalf("create profile observation: %v", err)
	}
	profile := &storage.Profile{ID: "profile_chrome", ObservationID: profileObservation.ID, BrowserName: "Chrome"}
	if err := store.CreateProfile(ctx, profile); err != nil {
		t.Fatalf("create profile: %v", err)
	}
	reportData := `{"observation_id":"` + observation.ID + `","best_match":{"profile_id":"profile_chrome","label":"Chrome 137","similarity":82},"ranked_matches":[],"issues":[]}`
	if err := store.CreateReport(ctx, &storage.Report{
		ObservationID: observation.ID,
		BestProfileID: "profile_chrome",
		Similarity:    82,
		Data:          json.RawMessage(reportData),
	}); err != nil {
		t.Fatalf("create report: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "python-requests/2.32 - Chrome 137") {
		t.Fatalf("home page does not contain report title: %s", rec.Body.String())
	}
}

func TestReportView(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &storage.Observation{
		Kind:      "client_request",
		UserAgent: "curl/8.7.1",
	}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	profileObservation := &storage.Observation{Kind: "browser_profile"}
	if err := store.CreateObservation(ctx, profileObservation); err != nil {
		t.Fatalf("create profile observation: %v", err)
	}
	profile := &storage.Profile{ID: "profile_chrome", ObservationID: profileObservation.ID, BrowserName: "Chrome"}
	if err := store.CreateProfile(ctx, profile); err != nil {
		t.Fatalf("create profile: %v", err)
	}
	reportData := `{"observation_id":"` + observation.ID + `","best_match":{"profile_id":"profile_chrome","label":"Chrome 137","similarity":82},"ranked_matches":[],"issues":[{"category":"http","severity":"medium","field":"user_agent","message":"User-Agent differs."}]}`
	report := &storage.Report{
		ObservationID: observation.ID,
		BestProfileID: "profile_chrome",
		Similarity:    82,
		Data:          json.RawMessage(reportData),
	}
	if err := store.CreateReport(ctx, report); err != nil {
		t.Fatalf("create report: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/reports/"+report.ID, nil)
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, expected := range []string{"curl/8.7.1 \u2014 Chrome 137", "82%", "User-Agent differs.", "Copy JSON"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("report page missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, `<pre`) {
		t.Fatalf("report page should not render visible raw JSON: %s", body)
	}
}

func TestGateAnalyzesAgainstProfile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	profileObservation := &storage.Observation{
		Kind:      "browser_profile",
		Label:     "Chrome 137",
		UserAgent: "Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36",
		Data:      json.RawMessage(`{"http":{"protocol":"HTTP/1.1","user_agent":"Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36","headers":{"Accept":["text/html"],"Accept-Language":["en-US"],"Sec-Ch-Ua":["Chromium"]}},"tls":{"present":false},"browser":{}}`),
	}
	if err := store.CreateObservation(ctx, profileObservation); err != nil {
		t.Fatalf("create profile observation: %v", err)
	}
	if err := store.CreateProfile(ctx, &storage.Profile{ObservationID: profileObservation.ID, BrowserName: "Chrome", BrowserVersion: "137"}); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/gate", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("User-Agent", "python-requests/2.32")
	req.Header.Set("Accept", "*/*")
	rec := httptest.NewRecorder()

	New(store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var response struct {
		Report struct {
			BestMatch *struct {
				Label      string `json:"label"`
				Similarity int    `json:"similarity"`
			} `json:"best_match"`
			Issues []struct {
				Field string `json:"field"`
			} `json:"issues"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if response.Report.BestMatch == nil {
		t.Fatal("expected best match")
	}
	if response.Report.BestMatch.Label != "Chrome 137" {
		t.Fatalf("best label = %q, want Chrome 137", response.Report.BestMatch.Label)
	}
	if response.Report.BestMatch.Similarity >= 100 {
		t.Fatalf("similarity = %d, want below 100", response.Report.BestMatch.Similarity)
	}
	if len(response.Report.Issues) == 0 {
		t.Fatal("expected issues")
	}
}
