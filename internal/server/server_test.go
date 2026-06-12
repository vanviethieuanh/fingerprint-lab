package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

	body := []byte(`{
  "browser": {
    "user_agent": "Mozilla/5.0 AppleWebKit/537.36 Chrome/137.0.0.0 Safari/537.36",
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
