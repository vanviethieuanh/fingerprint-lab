package server

import (
	"context"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"fingerprint-lab/internal/analyzer"
	"fingerprint-lab/internal/collector"
	"fingerprint-lab/internal/report"
	"fingerprint-lab/internal/storage"
)

type Server struct {
	store *storage.Store
}

func New(store *storage.Store) http.Handler {
	server := &Server{store: store}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", server.handleHome)
	mux.HandleFunc("GET /record", server.handleRecord)
	mux.HandleFunc("GET /api/profiles", server.handleListProfiles)
	mux.HandleFunc("POST /api/profiles", server.handleCreateProfile)
	mux.HandleFunc("DELETE /api/profiles/{id}", server.handleDeleteProfile)
	mux.HandleFunc("GET /healthz", server.handleHealthz)
	mux.HandleFunc("/gate", server.handleGate)
	return mux
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.listProfiles(r.Context())
	if err != nil {
		slog.Error("list profiles for home", "error", err)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := homeTemplate.Execute(w, map[string]any{
		"Profiles": profiles,
		"Error":    err,
	}); err != nil {
		slog.Error("render home", "error", err)
	}
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := recordTemplate.Execute(w, nil); err != nil {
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

var homeTemplate = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Fingerprint Lab</title>
</head>
<body>
  <main>
    <h1>Fingerprint Lab</h1>
    <p>Local browser-similarity observability server.</p>
    <p>Status: running</p>
    <p><a href="/record">Record this browser</a></p>

    <h2>Browser Profiles</h2>
    {{if .Error}}
      <p>Profiles unavailable.</p>
    {{else if .Profiles}}
      <ul>
        {{range .Profiles}}
          <li>{{if .BrowserName}}{{.BrowserName}}{{else}}Unknown browser{{end}}{{if .BrowserVersion}} {{.BrowserVersion}}{{end}}{{if .Platform}} on {{.Platform}}{{end}}</li>
        {{end}}
      </ul>
    {{else}}
      <p>No browser profiles captured yet.</p>
    {{end}}
  </main>
</body>
</html>
`))

var recordTemplate = template.Must(template.New("record").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Record Browser - Fingerprint Lab</title>
</head>
<body>
  <main>
    <h1>Record Browser</h1>
    <p id="status">Capturing this browser...</p>
    <pre id="result"></pre>
  </main>
  <script>
    async function collect() {
      const uaData = navigator.userAgentData ? {
        brands: navigator.userAgentData.brands,
        mobile: navigator.userAgentData.mobile,
        platform: navigator.userAgentData.platform,
        high_entropy: navigator.userAgentData.getHighEntropyValues ? await navigator.userAgentData.getHighEntropyValues([
          'architecture', 'bitness', 'fullVersionList', 'model', 'platformVersion', 'uaFullVersion', 'wow64'
        ]) : null
      } : null;

      return {
        label: '',
        browser: {
          user_agent: navigator.userAgent,
          language: navigator.language,
          languages: navigator.languages,
          platform: navigator.platform,
          user_agent_data: uaData,
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          screen: {
            width: screen.width,
            height: screen.height,
            color_depth: screen.colorDepth,
            pixel_depth: screen.pixelDepth
          },
          viewport: {
            width: window.innerWidth,
            height: window.innerHeight
          },
          device_pixel_ratio: window.devicePixelRatio
        }
      };
    }

    async function record() {
      const status = document.getElementById('status');
      const result = document.getElementById('result');
      try {
        const response = await fetch('/api/profiles', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(await collect())
        });
        const data = await response.json();
        status.textContent = response.ok ? 'Captured' : 'Capture failed';
        result.textContent = JSON.stringify(data, null, 2);
      } catch (error) {
        status.textContent = 'Capture failed';
        result.textContent = String(error);
      }
    }

    record();
  </script>
</body>
</html>
`))
