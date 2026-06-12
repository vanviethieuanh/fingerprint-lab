package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type Observation struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Label      string          `json:"label,omitempty"`
	UserAgent  string          `json:"user_agent,omitempty"`
	RemoteAddr string          `json:"remote_addr,omitempty"`
	ObservedAt time.Time       `json:"observed_at"`
	Data       json.RawMessage `json:"data"`
}

type Profile struct {
	ID             string    `json:"id"`
	ObservationID  string    `json:"observation_id"`
	BrowserName    string    `json:"browser_name,omitempty"`
	BrowserVersion string    `json:"browser_version,omitempty"`
	Platform       string    `json:"platform,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

type Report struct {
	ID            string          `json:"id"`
	ObservationID string          `json:"observation_id"`
	BestProfileID string          `json:"best_profile_id,omitempty"`
	Similarity    int             `json:"similarity"`
	Data          json.RawMessage `json:"data"`
	CreatedAt     time.Time       `json:"created_at"`
}

func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}

	store := &Store{db: db}
	if err := store.init(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) CreateObservation(ctx context.Context, observation *Observation) error {
	if observation == nil {
		return errors.New("observation is nil")
	}
	if observation.Kind == "" {
		return errors.New("observation kind is required")
	}
	if len(observation.Data) == 0 {
		observation.Data = json.RawMessage(`{}`)
	}
	if !json.Valid(observation.Data) {
		return errors.New("observation data must be valid JSON")
	}
	if observation.ID == "" {
		observation.ID = newID("obs")
	}
	if observation.ObservedAt.IsZero() {
		observation.ObservedAt = time.Now().UTC()
	}

	_, err := s.db.ExecContext(ctx, `
insert into observations (id, kind, label, user_agent, remote_addr, observed_at, data_json)
values (?, ?, ?, ?, ?, ?, ?)
`, observation.ID, observation.Kind, observation.Label, observation.UserAgent, observation.RemoteAddr, formatTime(observation.ObservedAt), string(observation.Data))
	return err
}

func (s *Store) GetObservation(ctx context.Context, id string) (*Observation, error) {
	row := s.db.QueryRowContext(ctx, `
select id, kind, label, user_agent, remote_addr, observed_at, data_json
from observations
where id = ?
`, id)

	var observation Observation
	var observedAt string
	var data string
	if err := row.Scan(&observation.ID, &observation.Kind, &observation.Label, &observation.UserAgent, &observation.RemoteAddr, &observedAt, &data); err != nil {
		return nil, err
	}

	parsed, err := parseTime(observedAt)
	if err != nil {
		return nil, err
	}
	observation.ObservedAt = parsed
	observation.Data = json.RawMessage(data)

	return &observation, nil
}

func (s *Store) CreateProfile(ctx context.Context, profile *Profile) error {
	if profile == nil {
		return errors.New("profile is nil")
	}
	if profile.ObservationID == "" {
		return errors.New("profile observation_id is required")
	}
	if profile.ID == "" {
		profile.ID = newID("profile")
	}
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = time.Now().UTC()
	}

	_, err := s.db.ExecContext(ctx, `
insert into profiles (id, observation_id, browser_name, browser_version, platform, created_at)
values (?, ?, ?, ?, ?, ?)
`, profile.ID, profile.ObservationID, profile.BrowserName, profile.BrowserVersion, profile.Platform, formatTime(profile.CreatedAt))
	return err
}

func (s *Store) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, `
select id, observation_id, browser_name, browser_version, platform, created_at
from profiles
order by created_at desc
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var profiles []Profile
	for rows.Next() {
		var profile Profile
		var createdAt string
		if err := rows.Scan(&profile.ID, &profile.ObservationID, &profile.BrowserName, &profile.BrowserVersion, &profile.Platform, &createdAt); err != nil {
			return nil, err
		}
		parsed, err := parseTime(createdAt)
		if err != nil {
			return nil, err
		}
		profile.CreatedAt = parsed
		profiles = append(profiles, profile)
	}

	return profiles, rows.Err()
}

func (s *Store) DeleteProfile(ctx context.Context, id string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var observationID string
	err = tx.QueryRowContext(ctx, `select observation_id from profiles where id = ?`, id).Scan(&observationID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	if _, err := tx.ExecContext(ctx, `delete from profiles where id = ?`, id); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `delete from observations where id = ?`, observationID); err != nil {
		return false, err
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) CreateReport(ctx context.Context, report *Report) error {
	if report == nil {
		return errors.New("report is nil")
	}
	if report.ObservationID == "" {
		return errors.New("report observation_id is required")
	}
	if len(report.Data) == 0 {
		report.Data = json.RawMessage(`{}`)
	}
	if !json.Valid(report.Data) {
		return errors.New("report data must be valid JSON")
	}
	if report.ID == "" {
		report.ID = newID("report")
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now().UTC()
	}

	_, err := s.db.ExecContext(ctx, `
insert into reports (id, observation_id, best_profile_id, similarity, report_json, created_at)
values (?, ?, nullif(?, ''), ?, ?, ?)
`, report.ID, report.ObservationID, report.BestProfileID, report.Similarity, string(report.Data), formatTime(report.CreatedAt))
	return err
}

func (s *Store) GetReport(ctx context.Context, id string) (*Report, error) {
	row := s.db.QueryRowContext(ctx, `
select id, observation_id, coalesce(best_profile_id, ''), similarity, report_json, created_at
from reports
where id = ?
`, id)

	var report Report
	var createdAt string
	var data string
	if err := row.Scan(&report.ID, &report.ObservationID, &report.BestProfileID, &report.Similarity, &data, &createdAt); err != nil {
		return nil, err
	}

	parsed, err := parseTime(createdAt)
	if err != nil {
		return nil, err
	}
	report.CreatedAt = parsed
	report.Data = json.RawMessage(data)

	return &report, nil
}

func (s *Store) ListReportsForObservation(ctx context.Context, observationID string) ([]Report, error) {
	rows, err := s.db.QueryContext(ctx, `
select id, observation_id, coalesce(best_profile_id, ''), similarity, report_json, created_at
from reports
where observation_id = ?
order by created_at desc
`, observationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reports []Report
	for rows.Next() {
		var report Report
		var createdAt string
		var data string
		if err := rows.Scan(&report.ID, &report.ObservationID, &report.BestProfileID, &report.Similarity, &data, &createdAt); err != nil {
			return nil, err
		}

		parsed, err := parseTime(createdAt)
		if err != nil {
			return nil, err
		}
		report.CreatedAt = parsed
		report.Data = json.RawMessage(data)
		reports = append(reports, report)
	}

	return reports, rows.Err()
}

func (s *Store) ListRecentReports(ctx context.Context, limit int) ([]Report, error) {
	if limit <= 0 {
		return []Report{}, nil
	}
	if limit > 50 {
		limit = 50
	}

	rows, err := s.db.QueryContext(ctx, `
select id, observation_id, coalesce(best_profile_id, ''), similarity, report_json, created_at
from reports
order by created_at desc
limit ?
`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reports []Report
	for rows.Next() {
		var report Report
		var createdAt string
		var data string
		if err := rows.Scan(&report.ID, &report.ObservationID, &report.BestProfileID, &report.Similarity, &data, &createdAt); err != nil {
			return nil, err
		}

		parsed, err := parseTime(createdAt)
		if err != nil {
			return nil, err
		}
		report.CreatedAt = parsed
		report.Data = json.RawMessage(data)
		reports = append(reports, report)
	}

	return reports, rows.Err()
}

func (s *Store) init(ctx context.Context) error {
	statements := []string{
		`pragma foreign_keys = on`,
		`create table if not exists observations (
	id text primary key,
	kind text not null,
	label text not null default '',
	user_agent text not null default '',
	remote_addr text not null default '',
	observed_at text not null,
	data_json text not null check (json_valid(data_json))
)`,
		`create table if not exists profiles (
	id text primary key,
	observation_id text not null references observations(id) on delete cascade,
	browser_name text not null default '',
	browser_version text not null default '',
	platform text not null default '',
	created_at text not null
)`,
		`create table if not exists reports (
	id text primary key,
	observation_id text not null references observations(id) on delete cascade,
	best_profile_id text references profiles(id) on delete set null,
	similarity integer not null check (similarity >= 0 and similarity <= 100),
	report_json text not null check (json_valid(report_json)),
	created_at text not null
)`,
		`create index if not exists observations_kind_observed_at_idx on observations(kind, observed_at desc)`,
		`create index if not exists profiles_created_at_idx on profiles(created_at desc)`,
		`create index if not exists reports_observation_id_idx on reports(observation_id)`,
	}

	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}

	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse time %q: %w", value, err)
	}
	return parsed, nil
}

func newID(prefix string) string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		panic(fmt.Sprintf("generate random id: %v", err))
	}
	return prefix + "_" + hex.EncodeToString(bytes[:])
}
