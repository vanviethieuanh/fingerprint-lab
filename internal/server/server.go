package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"fingerprint-lab/internal/analyzer"
	"fingerprint-lab/internal/collector"
	"fingerprint-lab/internal/fingerprint"
	"fingerprint-lab/internal/report"
	"fingerprint-lab/internal/storage"
	"fingerprint-lab/internal/ui"
)

type Server struct {
	store     *storage.Store
	templates *templateSet
}

type dashboardProfile struct {
	storage.Profile
	CaptureScheme string
}

type dashboardReport struct {
	ID             string
	ObservationID  string
	ClientLabel    string
	Similarity     int
	BestMatchLabel string
	IssueCount     int
	CreatedAt      time.Time
}

type reportView struct {
	ID             string
	ObservationID  string
	ClientLabel    string
	Similarity     int
	CreatedAt      time.Time
	Report         report.Report
	RawJSON        string
	ClientHello    *storage.ClientHelloData
}

type templateSet struct {
	templates *template.Template
}

func (t *templateSet) Execute(w http.ResponseWriter, name string, data any) error {
	return t.templates.ExecuteTemplate(w, name, data)
}

func New(store *storage.Store) http.Handler {
	templates, err := ui.Templates()
	if err != nil {
		panic(err)
	}
	staticHandler, err := ui.StaticHandler()
	if err != nil {
		panic(err)
	}

	server := &Server{
		store:     store,
		templates: &templateSet{templates: templates},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", server.handleHome)
	mux.HandleFunc("GET /record", server.handleRecord)
	mux.Handle("GET /static/", http.StripPrefix("/static/", staticHandler))
	mux.HandleFunc("GET /api/profiles", server.handleListProfiles)
	mux.HandleFunc("POST /api/profiles", server.handleCreateProfile)
	mux.HandleFunc("DELETE /api/profiles/{id}", server.handleDeleteProfile)
	mux.HandleFunc("GET /reports/{id}", server.handleReportView)
	mux.HandleFunc("GET /api/reports/{id}", server.handleGetReport)
	mux.HandleFunc("GET /healthz", server.handleHealthz)
	mux.HandleFunc("/gate", server.handleGate)
	return mux
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.listDashboardProfiles(r.Context())
	if err != nil {
		slog.Error("list profiles for home", "error", err)
	}
	reports, reportsErr := s.listDashboardReports(r.Context())
	if reportsErr != nil {
		slog.Error("list reports for home", "error", reportsErr)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.Execute(w, "home", map[string]any{
		"Profiles":     profiles,
		"Reports":      reports,
		"Error":        err,
		"ReportsError": reportsErr,
	}); err != nil {
		slog.Error("render home", "error", err)
	}
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.Execute(w, "record", nil); err != nil {
		slog.Error("render record", "error", err)
	}
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.listProfiles(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to list profiles",
		})
		return
	}
	if profiles == nil {
		profiles = []storage.Profile{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": profiles,
	})
}

func (s *Server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "error",
			"error":  "storage is not configured",
		})
		return
	}

	var payload profileCapturePayload
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"status": "error",
			"error":  "invalid JSON payload",
		})
		return
	}
	if payload.Browser == nil {
		payload.Browser = map[string]any{}
	}

	requestData, err := collector.CaptureRequest(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}

	userAgent := firstString(browserString(payload.Browser, "user_agent"), r.UserAgent())
	data, err := mergeBrowserData(requestData, payload.Browser, userAgent)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}

	browserName, browserVersion := inferBrowser(userAgent)
	platform := inferPlatform(payload.Browser)
	label := strings.TrimSpace(payload.Label)
	if label == "" {
		label = profileLabel(browserName, browserVersion)
	}

	observation := &storage.Observation{
		Kind:       "browser_profile",
		Label:      label,
		UserAgent:  userAgent,
		RemoteAddr: r.RemoteAddr,
		Data:       data,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if err := s.store.CreateObservation(ctx, observation); err != nil {
		slog.Error("store browser observation", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to store observation",
		})
		return
	}

	// Store ClientHello data if available
	if clientHello := collector.GetClientHello(r.RemoteAddr); clientHello != nil {
		clientHelloData := fingerprint.ToClientHelloData(clientHello.ClientHelloInfo, observation.ID)
		if clientHelloData != nil {
			if err := s.store.CreateClientHello(ctx, clientHelloData); err != nil {
				slog.Warn("failed to store client hello", "error", err)
				// Don't fail the request; ClientHello storage is not critical
			}
		}
	}

	profile := &storage.Profile{
		ObservationID:  observation.ID,
		BrowserName:    browserName,
		BrowserVersion: browserVersion,
		Platform:       platform,
	}
	if err := s.store.CreateProfile(ctx, profile); err != nil {
		slog.Error("store browser profile", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to store profile",
		})
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"status":         "captured",
		"profile":        profile,
		"observation_id": observation.ID,
	})
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "error",
			"error":  "storage is not configured",
		})
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"status": "error",
			"error":  "profile id is required",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	deleted, err := s.store.DeleteProfile(ctx, id)
	if err != nil {
		slog.Error("delete profile", "profile_id", id, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to delete profile",
		})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"status": "error",
			"error":  "profile not found",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "deleted",
		"profile_id": id,
	})
}

func (s *Server) listProfiles(ctx context.Context) ([]storage.Profile, error) {
	if s.store == nil {
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.store.ListProfiles(ctx)
}

func (s *Server) listDashboardProfiles(ctx context.Context) ([]dashboardProfile, error) {
	profiles, err := s.listProfiles(ctx)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	dashboardProfiles := make([]dashboardProfile, 0, len(profiles))
	for _, profile := range profiles {
		observation, err := s.store.GetObservation(ctx, profile.ObservationID)
		if err != nil {
			return nil, err
		}
		dashboardProfiles = append(dashboardProfiles, dashboardProfile{
			Profile:       profile,
			CaptureScheme: captureScheme(observation.Data),
		})
	}

	return dashboardProfiles, nil
}

func (s *Server) listDashboardReports(ctx context.Context) ([]dashboardReport, error) {
	if s.store == nil {
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	reports, err := s.store.ListRecentReports(ctx, 50)
	if err != nil {
		return nil, err
	}

	summaries := make([]dashboardReport, 0, len(reports))
	for _, storedReport := range reports {
		var reportData report.Report
		if err := json.Unmarshal(storedReport.Data, &reportData); err != nil {
			return nil, err
		}
		observation, err := s.store.GetObservation(ctx, storedReport.ObservationID)
		if err != nil {
			return nil, err
		}

		summary := dashboardReport{
			ID:            storedReport.ID,
			ObservationID: storedReport.ObservationID,
			ClientLabel:   clientLabel(*observation),
			Similarity:    storedReport.Similarity,
			IssueCount:    len(reportData.Issues),
			CreatedAt:     storedReport.CreatedAt,
		}
		if reportData.BestMatch != nil {
			summary.BestMatchLabel = reportData.BestMatch.Label
			summary.Similarity = reportData.BestMatch.Similarity
		}
		summaries = append(summaries, summary)
	}

	return summaries, nil
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "error",
			"error":  "storage is not configured",
		})
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"status": "error",
			"error":  "report id is required",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	storedReport, err := s.store.GetReport(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"status": "error",
			"error":  "report not found",
		})
		return
	}
	if err != nil {
		slog.Error("get report", "report_id", id, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to get report",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":              storedReport.ID,
		"observation_id":  storedReport.ObservationID,
		"best_profile_id": storedReport.BestProfileID,
		"similarity":      storedReport.Similarity,
		"created_at":      storedReport.CreatedAt,
		"report":          json.RawMessage(storedReport.Data),
	})
}

func (s *Server) handleReportView(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "storage is not configured", http.StatusServiceUnavailable)
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "report id is required", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	storedReport, err := s.store.GetReport(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("get report view", "report_id", id, "error", err)
		http.Error(w, "failed to get report", http.StatusInternalServerError)
		return
	}

	var reportData report.Report
	if err := json.Unmarshal(storedReport.Data, &reportData); err != nil {
		slog.Error("parse report view", "report_id", id, "error", err)
		http.Error(w, "failed to parse report", http.StatusInternalServerError)
		return
	}

	observation, err := s.store.GetObservation(ctx, storedReport.ObservationID)
	if err != nil {
		slog.Error("get report observation", "report_id", id, "error", err)
		http.Error(w, "failed to get report observation", http.StatusInternalServerError)
		return
	}

	// Fetch ClientHello data if available
	var clientHello *storage.ClientHelloData
	clientHello, err = s.store.GetClientHelloByObservation(ctx, storedReport.ObservationID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		slog.Warn("get client hello for report", "report_id", id, "error", err)
		// Don't fail; ClientHello is optional
	}

	prettyJSON, err := prettyJSON(storedReport.Data)
	if err != nil {
		slog.Error("format report JSON", "report_id", id, "error", err)
		http.Error(w, "failed to format report", http.StatusInternalServerError)
		return
	}

	view := reportView{
		ID:            storedReport.ID,
		ObservationID: storedReport.ObservationID,
		ClientLabel:   clientLabel(*observation),
		Similarity:    storedReport.Similarity,
		CreatedAt:     storedReport.CreatedAt,
		Report:        reportData,
		RawJSON:       prettyJSON,
		ClientHello:   clientHello,
	}
	if reportData.BestMatch != nil {
		view.Similarity = reportData.BestMatch.Similarity
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.Execute(w, "report", view); err != nil {
		slog.Error("render report", "report_id", id, "error", err)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "unhealthy",
			"error":  "storage is not configured",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "unhealthy",
			"error":  err.Error(),
		})
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleGate(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "error",
			"error":  "storage is not configured",
		})
		return
	}

	data, err := collector.CaptureRequest(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}

	observation := &storage.Observation{
		Kind:       "client_request",
		Label:      "Gate request",
		UserAgent:  r.UserAgent(),
		RemoteAddr: r.RemoteAddr,
		Data:       data,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if err := s.store.CreateObservation(ctx, observation); err != nil {
		slog.Error("store gate observation", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to store observation",
		})
		return
	}

	// Store ClientHello data if available
	if clientHello := collector.GetClientHello(r.RemoteAddr); clientHello != nil {
		clientHelloData := fingerprint.ToClientHelloData(clientHello.ClientHelloInfo, observation.ID)
		if clientHelloData != nil {
			if err := s.store.CreateClientHello(ctx, clientHelloData); err != nil {
				slog.Warn("failed to store client hello", "error", err)
				// Don't fail the request; ClientHello storage is not critical
			}
		}
	}

	profileObservations, err := s.profileObservations(ctx)
	if err != nil {
		slog.Error("load profile observations", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to load profiles",
		})
		return
	}

	reportData, err := analyzer.Analyze(*observation, profileObservations)
	if err != nil {
		slog.Error("analyze gate observation", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to analyze observation",
		})
		return
	}

	reportJSON, err := json.Marshal(reportData)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  err.Error(),
		})
		return
	}

	storedReport := &storage.Report{
		ObservationID: observation.ID,
		Similarity:    reportSimilarity(reportData.BestMatch),
		Data:          reportJSON,
	}
	if reportData.BestMatch != nil {
		storedReport.BestProfileID = reportData.BestMatch.ProfileID
	}
	if err := s.store.CreateReport(ctx, storedReport); err != nil {
		slog.Error("store gate report", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status": "error",
			"error":  "failed to store report",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "captured",
		"observation_id": observation.ID,
		"report_id":      storedReport.ID,
		"kind":           observation.Kind,
		"data":           json.RawMessage(data),
		"report":         reportData,
	})
}

func (s *Server) profileObservations(ctx context.Context) ([]analyzer.ProfileObservation, error) {
	profiles, err := s.store.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}

	observations := make([]analyzer.ProfileObservation, 0, len(profiles))
	for _, profile := range profiles {
		observation, err := s.store.GetObservation(ctx, profile.ObservationID)
		if err != nil {
			return nil, err
		}
		observations = append(observations, analyzer.ProfileObservation{
			Profile:     profile,
			Observation: *observation,
		})
	}

	return observations, nil
}

func reportSimilarity(match *report.Match) int {
	if match == nil {
		return 0
	}
	return match.Similarity
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type profileCapturePayload struct {
	Label   string         `json:"label"`
	Browser map[string]any `json:"browser"`
}

func mergeBrowserData(requestData json.RawMessage, browser map[string]any, userAgent string) (json.RawMessage, error) {
	var data map[string]any
	if err := json.Unmarshal(requestData, &data); err != nil {
		return nil, err
	}
	if httpData, ok := data["http"].(map[string]any); ok && userAgent != "" {
		httpData["user_agent"] = userAgent
	}
	data["browser"] = browser
	return json.Marshal(data)
}

func captureScheme(data json.RawMessage) string {
	var observation struct {
		TLS map[string]any `json:"tls"`
	}
	if err := json.Unmarshal(data, &observation); err != nil {
		return "HTTP"
	}
	if mapBool(observation.TLS, "present") {
		return "HTTPS"
	}
	return "HTTP"
}

func mapBool(values map[string]any, key string) bool {
	value, ok := values[key].(bool)
	return ok && value
}

func prettyJSON(data json.RawMessage) (string, error) {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return "", err
	}
	formatted, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "", err
	}
	return string(formatted), nil
}

func inferBrowser(userAgent string) (string, string) {
	patterns := []struct {
		name string
		re   *regexp.Regexp
	}{
		{name: "Edge", re: regexp.MustCompile(`Edg/([0-9.]+)`)},
		{name: "Firefox", re: regexp.MustCompile(`Firefox/([0-9.]+)`)},
		{name: "Chrome", re: regexp.MustCompile(`Chrome/([0-9.]+)`)},
		{name: "Safari", re: regexp.MustCompile(`Version/([0-9.]+).*Safari/`)},
	}

	for _, pattern := range patterns {
		matches := pattern.re.FindStringSubmatch(userAgent)
		if len(matches) == 2 {
			return pattern.name, matches[1]
		}
	}

	return "Unknown", ""
}

func inferPlatform(browser map[string]any) string {
	if platform := browserString(browser, "platform"); platform != "" {
		return platform
	}

	userAgentData, ok := browser["user_agent_data"].(map[string]any)
	if !ok {
		return ""
	}
	return browserString(userAgentData, "platform")
}

func profileLabel(browserName, browserVersion string) string {
	if browserName == "" || browserName == "Unknown" {
		return "Browser profile"
	}
	if browserVersion == "" {
		return browserName
	}
	major, _, _ := strings.Cut(browserVersion, ".")
	return browserName + " " + major
}

func browserString(values map[string]any, key string) string {
	value, ok := values[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

func firstString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func clientLabel(observation storage.Observation) string {
	userAgent := strings.TrimSpace(observation.UserAgent)
	if userAgent == "" {
		return "Unknown client"
	}

	lower := strings.ToLower(userAgent)
	switch {
	case strings.Contains(lower, "python-requests"):
		return versionToken(userAgent, "python-requests/")
	case strings.Contains(lower, "scrapy"):
		return versionToken(userAgent, "Scrapy/")
	case strings.Contains(lower, "curl/"):
		return versionToken(userAgent, "curl/")
	case strings.Contains(lower, "wget/"):
		return versionToken(userAgent, "Wget/")
	case strings.Contains(lower, "go-http-client"):
		return "Go HTTP client"
	case strings.Contains(lower, "chrome/"):
		return "Chrome client"
	case strings.Contains(lower, "firefox/"):
		return "Firefox client"
	case strings.Contains(lower, "safari/"):
		return "Safari client"
	default:
		if len(userAgent) > 40 {
			return userAgent[:40] + "..."
		}
		return userAgent
	}
}

func versionToken(userAgent, marker string) string {
	index := strings.Index(strings.ToLower(userAgent), strings.ToLower(marker))
	if index < 0 {
		return strings.TrimSuffix(marker, "/")
	}
	value := userAgent[index:]
	if end := strings.IndexAny(value, " ;)"); end >= 0 {
		value = value[:end]
	}
	return value
}
