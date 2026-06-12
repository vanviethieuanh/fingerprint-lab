package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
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

func TestDeleteProfileDeletesProfileAndObservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &Observation{Kind: "browser_profile"}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}
	profile := &Profile{ObservationID: observation.ID, BrowserName: "Chrome"}
	if err := store.CreateProfile(ctx, profile); err != nil {
		t.Fatalf("create profile: %v", err)
	}

	deleted, err := store.DeleteProfile(ctx, profile.ID)
	if err != nil {
		t.Fatalf("delete profile: %v", err)
	}
	if !deleted {
		t.Fatal("expected profile deletion")
	}

	profiles, err := store.ListProfiles(ctx)
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	if len(profiles) != 0 {
		t.Fatalf("profiles length = %d, want 0", len(profiles))
	}
	if _, err := store.GetObservation(ctx, observation.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("get deleted observation error = %v, want sql.ErrNoRows", err)
	}
}

func TestDeleteProfileReturnsFalseForMissingProfile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	deleted, err := store.DeleteProfile(ctx, "profile_missing")
	if err != nil {
		t.Fatalf("delete profile: %v", err)
	}
	if deleted {
		t.Fatal("expected missing profile to return false")
	}
}

func TestListRecentReportsLimitsAndOrdersByNewest(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	observation := &Observation{Kind: "client_request"}
	if err := store.CreateObservation(ctx, observation); err != nil {
		t.Fatalf("create observation: %v", err)
	}

	base := time.Date(2026, 6, 12, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 55; i++ {
		report := &Report{
			ObservationID: observation.ID,
			Similarity:    i,
			Data:          json.RawMessage(`{"observation_id":"obs","ranked_matches":[],"issues":[]}`),
			CreatedAt:     base.Add(time.Duration(i) * time.Minute),
		}
		if err := store.CreateReport(ctx, report); err != nil {
			t.Fatalf("create report %d: %v", i, err)
		}
	}

	reports, err := store.ListRecentReports(ctx, 100)
	if err != nil {
		t.Fatalf("list recent reports: %v", err)
	}
	if len(reports) != 50 {
		t.Fatalf("reports length = %d, want 50", len(reports))
	}
	if reports[0].Similarity != 54 {
		t.Fatalf("first similarity = %d, want 54", reports[0].Similarity)
	}
	if reports[len(reports)-1].Similarity != 5 {
		t.Fatalf("last similarity = %d, want 5", reports[len(reports)-1].Similarity)
	}
}
