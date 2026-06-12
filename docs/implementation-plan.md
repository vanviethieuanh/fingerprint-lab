# Implementation Plan

This document tracks the build phases for Fingerprint Lab.
The README describes the product; this file describes execution order.

## Stack Decisions

- Language: Go
- Server: standard `net/http`
- Storage: SQLite using `modernc.org/sqlite`
- Frontend: embedded static assets, initially plain HTML
- Data format: JSON

## Build Order

1. Runnable `fp-lab serve`.
2. SQLite schema and storage.
3. Observation collector for HTTP requests.
4. Browser profile recording.
5. `/gate` capture.
6. JSON report contract.
7. First analyzers and scoring.
8. Minimal UI.
9. Tests.
10. Documentation updates.

## Phase 1: Runnable Server

Goal: create the smallest useful server skeleton.

- Create Go module.
- Add `fp-lab serve` command.
- Add `--addr` flag with default `localhost:8080`.
- Start HTTP server.
- Add `GET /` landing page.
- Add `GET /healthz` health endpoint.
- Add placeholder `ANY /gate` JSON response.
- Verify with `go fmt`, `go test`, and `go build`.

## Phase 2: SQLite Storage

Goal: persist raw observations, profiles, and reports locally.

- Add `modernc.org/sqlite` dependency.
- Add `--db` flag with default `./fingerprint-lab.db`.
- Initialize schema on startup.
- Add repository functions for observations, profiles, and reports.
- Store flexible JSON blobs instead of rigid fingerprint columns.

## Phase 3: HTTP Observation Collector

Goal: convert incoming requests into raw observations.

- Capture method, path, query, protocol, host, headers, user agent,
  remote address, and timestamps.
- Capture TLS connection state when available.
- Treat header ordering as best-effort with standard `net/http`.
- Avoid storing full request bodies by default.

## Phase 4: Browser Profile Recording

Goal: create browser baseline profiles.

- Add browser recording page.
- Capture server-side request data.
- Capture browser-side JavaScript signals.
- Store profile observations.
- List captured profiles in the UI.

## Phase 5: Gate Endpoint

Goal: capture arbitrary clients and return analysis.

- Store each `/gate` request as a client observation.
- Compare the observation against saved profiles.
- Return JSON report immediately.
- Save generated reports.

## Phase 6: Report Contract

Goal: create stable machine-readable output for tools and AI agents.

- Define report structs.
- Include best match, ranked matches, similarity, and issues.
- Keep issue records stable and explicit.
- Add golden tests once report shape settles.

## Phase 7: Analyzers and Scoring

Goal: produce explainable differences.

- Implement HTTP version comparison.
- Implement header presence comparison.
- Implement selected header value comparison.
- Implement TLS state comparison where available.
- Use a weighted penalty score from 100 down to 0.

## Phase 8: Minimal UI

Goal: make local analysis usable by humans.

- Show profile capture status.
- Show recent client observations.
- Show report summaries.
- Link to raw JSON reports.

## Known MVP Limits

- Standard Go `net/http` does not expose true wire-level header ordering reliably.
- Standard post-handshake TLS state does not expose full ClientHello or true JA3.
- HTTP/2 SETTINGS are not fully available through basic handlers.
- Lower-level collectors can be added later without changing the observation-first model.
