package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
	TLSSimilarity  int
	HTTPSimilarity int
	CreatedAt      time.Time
	Report         report.Report
	RawJSON        string
	ClientHello    *storage.ClientHelloData
	TLSInfo        *tlsInfoView
}

// tlsInfoView holds decoded ClientHello fields for template rendering.
type tlsInfoView struct {
	VersionName       string
	OfferedCiphers    []string
	SupportedCurves   []string
	SupportedPoints   []string
	SignatureSchemes   []string
	SupportedVersions []string
	Extensions        []string
	SupportedProtos   []string
	// JA3 segments for color-highlighted display
	JA3Version    string
	JA3Ciphers    string
	JA3Extensions string
	JA3Curves     string
	JA3Points     string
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
		view.TLSSimilarity = reportData.BestMatch.TLSSimilarity
		view.HTTPSimilarity = reportData.BestMatch.HTTPSimilarity
	}
	if clientHello != nil {
		view.TLSInfo = decodeTLSInfo(clientHello)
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

func decodeTLSInfo(ch *storage.ClientHelloData) *tlsInfoView {
	info := &tlsInfoView{
		VersionName: tlsVersionName(ch.ClientHelloVersion),
	}

	var ciphers []uint16
	if json.Unmarshal(ch.OfferedCiphers, &ciphers) == nil {
		for _, c := range ciphers {
			info.OfferedCiphers = append(info.OfferedCiphers, tlsCipherName(c))
		}
	}

	var curves []uint16
	if json.Unmarshal(ch.SupportedCurves, &curves) == nil {
		for _, c := range curves {
			info.SupportedCurves = append(info.SupportedCurves, tlsCurveName(c))
		}
	}

	var points []uint8
	if json.Unmarshal(ch.SupportedPoints, &points) == nil {
		for _, p := range points {
			info.SupportedPoints = append(info.SupportedPoints, pointFormatName(p))
		}
	}

	var schemes []uint16
	if json.Unmarshal(ch.SignatureSchemes, &schemes) == nil {
		for _, s := range schemes {
			info.SignatureSchemes = append(info.SignatureSchemes, sigSchemeName(s))
		}
	}

	var versions []uint16
	if json.Unmarshal(ch.SupportedVersions, &versions) == nil {
		for _, v := range versions {
			info.SupportedVersions = append(info.SupportedVersions, tlsVersionName(v))
		}
	}

	var exts []uint16
	if json.Unmarshal(ch.Extensions, &exts) == nil {
		for _, e := range exts {
			info.Extensions = append(info.Extensions, tlsExtensionName(e))
		}
	}

	var protos []string
	if json.Unmarshal(ch.SupportedProtos, &protos) == nil {
		info.SupportedProtos = protos
	}

	// Build JA3 segments from stored arrays for highlighted display.
	// JA3String format: SSLVersion,Ciphers,Extensions,EllipticCurves,PointFormats
	// (all values comma-joined within groups too)
	parts := strings.SplitN(ch.JA3String, ",", 2)
	if len(parts) == 2 {
		info.JA3Version = parts[0]
		// Remaining: Ciphers,Extensions,EllipticCurves,PointFormats
		// Count by known group sizes (ciphers, extensions, curves, points)
		cipherCount := len(ciphers)
		extCount := len(exts)
		curveCount := len(curves)

		all := strings.Split(parts[1], ",")
		i := 0
		if cipherCount <= len(all) {
			info.JA3Ciphers = strings.Join(all[i:i+cipherCount], ",")
			i += cipherCount
		}
		if extCount <= len(all)-i {
			info.JA3Extensions = strings.Join(all[i:i+extCount], ",")
			i += extCount
		}
		if curveCount <= len(all)-i {
			info.JA3Curves = strings.Join(all[i:i+curveCount], ",")
			i += curveCount
		}
		if i < len(all) {
			info.JA3Points = strings.Join(all[i:], ",")
		}
	} else {
		info.JA3Version = ch.JA3String
	}

	return info
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}

func tlsCipherName(c uint16) string {
	names := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
		0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
		0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
		0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
		0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
		0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	}
	if name, ok := names[c]; ok {
		return fmt.Sprintf("%s (0x%04X)", name, c)
	}
	return fmt.Sprintf("0x%04X", c)
}

func tlsCurveName(c uint16) string {
	names := map[uint16]string{
		29: "x25519",
		23: "secp256r1",
		24: "secp384r1",
		25: "secp521r1",
		256: "ffdhe2048",
		257: "ffdhe3072",
	}
	if name, ok := names[c]; ok {
		return fmt.Sprintf("%s (%d)", name, c)
	}
	return fmt.Sprintf("%d", c)
}

func pointFormatName(p uint8) string {
	switch p {
	case 0:
		return "uncompressed (0)"
	case 1:
		return "ansiX962_compressed_prime (1)"
	case 2:
		return "ansiX962_compressed_char2 (2)"
	default:
		return fmt.Sprintf("%d", p)
	}
}

func sigSchemeName(s uint16) string {
	names := map[uint16]string{
		0x0401: "rsa_pkcs1_sha256",
		0x0501: "rsa_pkcs1_sha384",
		0x0601: "rsa_pkcs1_sha512",
		0x0403: "ecdsa_secp256r1_sha256",
		0x0503: "ecdsa_secp384r1_sha384",
		0x0603: "ecdsa_secp521r1_sha512",
		0x0804: "rsa_pss_rsae_sha256",
		0x0805: "rsa_pss_rsae_sha384",
		0x0806: "rsa_pss_rsae_sha512",
		0x0807: "ed25519",
		0x0808: "ed448",
		0x0809: "rsa_pss_pss_sha256",
		0x080A: "rsa_pss_pss_sha384",
		0x080B: "rsa_pss_pss_sha512",
		0x0201: "rsa_pkcs1_sha1",
		0x0203: "ecdsa_sha1",
	}
	if name, ok := names[s]; ok {
		return fmt.Sprintf("%s (0x%04X)", name, s)
	}
	return fmt.Sprintf("0x%04X", s)
}

func tlsExtensionName(e uint16) string {
	names := map[uint16]string{
		0:     "server_name",
		1:     "max_fragment_length",
		5:     "status_request",
		10:    "supported_groups",
		11:    "ec_point_formats",
		13:    "signature_algorithms",
		14:    "use_srtp",
		15:    "heartbeat",
		16:    "application_layer_protocol_negotiation",
		17:    "status_request_v2",
		18:    "signed_certificate_timestamp",
		21:    "padding",
		22:    "encrypt_then_mac",
		23:    "extended_master_secret",
		27:    "compress_certificate",
		28:    "record_size_limit",
		35:    "session_ticket",
		41:    "pre_shared_key",
		42:    "early_data",
		43:    "supported_versions",
		44:    "cookie",
		45:    "psk_key_exchange_modes",
		47:    "certificate_authorities",
		48:    "oid_filters",
		49:    "post_handshake_auth",
		50:    "signature_algorithms_cert",
		51:    "key_share",
		17513: "encrypted_client_hello",
		65281: "renegotiation_info",
	}
	if name, ok := names[e]; ok {
		return fmt.Sprintf("%s (%d)", name, e)
	}
	return fmt.Sprintf("%d", e)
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
