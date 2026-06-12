package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"fingerprint-lab/internal/storage"
)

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
}
