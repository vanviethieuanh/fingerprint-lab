package storage

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestStoreObservationProfileAndReport(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &Observation{
		Kind:       "browser_profile",
		Label:      "Chrome",
		UserAgent:  "Mozilla/5.0",
		RemoteAddr: "127.0.0.1:1234",
		Data:       json.RawMessage(`{"http":{"protocol":"HTTP/1.1"}}`),
	}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	if observation.ID == "" {
		t.Fatal("expected observation id")
	}

	storedObservation, err := store.GetObservation(ctx, observation.ID)
	if err != nil {
		t.Fatalf("get observation: %v", err)
	}
	if storedObservation.Kind != observation.Kind {
		t.Fatalf("kind = %q, want %q", storedObservation.Kind, observation.Kind)
	}

	profile := &Profile{
		ObservationID:  observation.ID,
		BrowserName:    "Chrome",
		BrowserVersion: "137",
		Platform:       "macOS",
	}
	if err := store.CreateProfile(ctx, profile); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	profiles, err := store.ListProfiles(ctx)
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	if len(profiles) != 1 {
		t.Fatalf("profiles length = %d, want 1", len(profiles))
	}
	if profiles[0].ObservationID != observation.ID {
		t.Fatalf("profile observation id = %q, want %q", profiles[0].ObservationID, observation.ID)
	}

	report := &Report{
		ObservationID: observation.ID,
		BestProfileID: profile.ID,
		Similarity:    92,
		Data:          json.RawMessage(`{"best_match":"chrome-137"}`),
	}
	if err := store.CreateReport(ctx, report); err != nil {
		t.Fatalf("create report: %v", err)
	}

	storedReport, err := store.GetReport(ctx, report.ID)
	if err != nil {
		t.Fatalf("get report: %v", err)
	}
	if storedReport.Similarity != 92 {
		t.Fatalf("similarity = %d, want 92", storedReport.Similarity)
	}
}

func TestStoreRejectsInvalidJSON(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	err = store.CreateObservation(ctx, &Observation{
		Kind: "client_request",
		Data: json.RawMessage(`{"http":`),
	})
	if err == nil {
		t.Fatal("expected invalid JSON error")
	}
}
