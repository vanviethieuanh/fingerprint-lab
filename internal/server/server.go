package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"fingerprint-lab/internal/collector"
	"fingerprint-lab/internal/storage"
)

type Server struct {
	store *storage.Store
}

func New(store *storage.Store) http.Handler {
	server := &Server{store: store}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", server.handleHome)
	mux.HandleFunc("GET /healthz", server.handleHealthz)
	mux.HandleFunc("/gate", server.handleGate)
	return mux
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html>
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
  </main>
</body>
</html>
`))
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

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "captured",
		"observation_id": observation.ID,
		"kind":           observation.Kind,
		"data":           json.RawMessage(data),
		"analysis": map[string]any{
			"status":  "not_implemented",
			"message": "analysis will be added in a later phase",
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
