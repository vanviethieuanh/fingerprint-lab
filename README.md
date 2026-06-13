# Fingerprint Lab

Fingerprint Lab is a local-first developer tool for understanding why an HTTP
client behaves differently from a real browser.

It is designed for observability, debugging, and analysis.
It does not attempt to bypass anti-bot systems, emulate specific vendors,
or predict whether a request will pass or fail any third-party protection
system.

The primary question Fingerprint Lab answers is:

> Why does this client look different from a real browser?

![Sample report page](docs/report-screenshot.png)

## Goals

- Capture observations from real browsers.
- Capture observations from arbitrary clients such as Scrapy, requests, curl,
  Playwright, Go, or Rust clients.
- Compare client observations against browser profiles.
- Produce human-readable and machine-readable reports.
- Support iterative improvement loops for developers and AI agents.

## Non-Goals

- Do not bypass anti-bot systems.
- Do not claim whether a request will pass Cloudflare, Akamai, DataDome,
  or similar systems.
- Do not generate fake fingerprints.
- Do not focus on evasion.
- Do not prematurely define a rigid fingerprint schema.

## Core Design

Fingerprint Lab stores observations first and derives meaning through analyzers.

```text
Observation
    ↓
Analyzers
    ↓
Report
```

An observation is raw captured data.
An analyzer compares observations and produces structured findings.

This keeps storage flexible as new signals are added later.

## User Workflow

### 1. Start the server

```bash
fp-lab serve
```

The server starts locally:

```text
http://localhost:8080
```

### 2. Record browser profiles

The user opens the local UI in real browsers.

```text
Chrome   [Waiting]
Firefox  [Waiting]
Safari   [Waiting]
Edge     [Waiting]
```

After each browser visits the recording page, Fingerprint Lab stores a baseline profile.

```text
Chrome   [Captured]
Firefox  [Captured]
Safari   [Captured]
Edge     [Waiting]
```

### 3. Test a client

The client under development sends requests to:

```text
http://localhost:8080/gate
```

Fingerprint Lab captures the request and compares it against recorded browser profiles.

### 4. Review the analysis

Human-readable report:

```text
Best Match:
Chrome 137 (92%)

Differences:
- JA3 mismatch
- HTTP/2 SETTINGS mismatch
- Missing sec-ch-ua
- Header ordering differs

Overall Similarity:
92%
```

Machine-readable report:

```json
{
  "best_match": "chrome-137",
  "similarity": 92,
  "issues": [
    {
      "category": "tls",
      "severity": "high",
      "field": "ja3"
    }
  ]
}
```

## MVP Scope

The first version should stay small and useful.

1. Browser profile recording.
2. Gate endpoint for arbitrary clients.
3. Raw observation storage.
4. TLS observation capture where available.
5. HTTP observation capture.
6. Basic analyzers for TLS and HTTP differences.
7. Similarity scoring.
8. Human-readable browser UI.
9. Stable JSON report output.

## Suggested Tech Stack

- Language: Go
- Server: standard `net/http`
- Storage: SQLite
- Frontend: embedded static assets with HTMX or a minimal SPA
- Data format: JSON

## Architecture

### Collector Layer

Captures raw observations from incoming traffic and browser-side probes.

Initial fields:

```json
{
  "tls": {},
  "http": {},
  "browser": {}
}
```

Candidate signals:

- TLS version
- Cipher suites
- JA3 or equivalent TLS summary
- ALPN
- HTTP version
- HTTP/2 settings where available
- Header names
- Header values
- Header ordering
- Client hints
- Basic browser JavaScript signals

### Profile Layer

Stores browser baseline observations.

Examples:

- Chrome 137
- Firefox 143
- Safari 18
- Edge 137

Profiles are reference points, not hard-coded truth.

### Analysis Layer

Compares a captured client observation against stored browser profiles.

Outputs:

- Ranked profile matches
- Similarity score
- Difference list
- Severity levels
- Stable machine-readable issue records

Example:

```json
{
  "similarity": 87,
  "closest_profile": "chrome-137"
}
```

### Reporting Layer

Produces two report formats.

Human-readable output is intended for the browser UI and terminal display.

Machine-readable output is intended for AI agents, scripts, and CI systems.

## Data Model Draft

Keep the schema flexible by storing observations as JSON.

### `observations`

- `id`
- `kind`: `browser_profile` or `client_request`
- `label`
- `user_agent`
- `remote_addr`
- `observed_at`
- `data_json`

### `profiles`

- `id`
- `observation_id`
- `browser_name`
- `browser_version`
- `platform`
- `created_at`

### `reports`

- `id`
- `observation_id`
- `best_profile_id`
- `similarity`
- `report_json`
- `created_at`

## HTTP API Draft

### `GET /`

Serves the local UI.

### `GET /record`

Serves the browser recording page.

### `POST /api/profiles`

Stores a browser profile observation.

### `GET /api/profiles`

Lists recorded profiles.

### `ANY /gate`

Captures an arbitrary client request, analyzes it, and returns a report.

### `GET /api/reports/{id}`

Returns a stored report as JSON.

## Implementation Plan

### Phase 1: Project Skeleton

- Create Go module.
- Add `fp-lab serve` command.
- Start an HTTP server on `localhost:8080`.
- Embed static assets.
- Add basic health endpoint.

### Phase 2: Storage

- Add SQLite dependency.
- Create migrations or simple schema initialization.
- Store raw observations as JSON.
- Add repository functions for observations, profiles, and reports.

### Phase 3: Browser Recording

- Build minimal UI showing browser capture status.
- Capture HTTP headers from the request.
- Capture browser-side JavaScript signals.
- Store browser observations as profiles.

### Phase 4: Gate Endpoint

- Add `ANY /gate` handler.
- Capture method, path, protocol, headers, header order where possible,
  body metadata, remote address, and TLS connection state.
- Store the client observation.
- Run analyzers against available profiles.
- Return JSON by default.

### Phase 5: Analyzers

- Implement HTTP header presence comparison.
- Implement header value comparison for selected fields.
- Implement header ordering comparison where possible.
- Implement TLS comparison using available Go `tls.ConnectionState` fields.
- Produce issue records with category, severity, field, expected, actual, and explanation.

### Phase 6: Similarity Scoring

- Start with a simple weighted score.
- Assign higher weight to TLS and protocol mismatches.
- Assign medium weight to missing browser headers and client hints.
- Assign lower weight to ordering differences.
- Keep score explainable rather than overly clever.

### Phase 7: UI Reporting

- Show captured profiles.
- Show recent client observations.
- Show best match, similarity score, and issue list.
- Link to raw JSON report.

### Phase 8: CLI Output

- Add terminal-friendly output for `fp-lab serve`.
- Print server URL.
- Print captured request summaries.
- Optionally add a command to list profiles and reports.

## Initial Report Shape

```json
{
  "observation_id": "obs_123",
  "best_match": {
    "profile_id": "profile_123",
    "label": "Chrome 137",
    "similarity": 92
  },
  "ranked_matches": [
    {
      "profile_id": "profile_123",
      "label": "Chrome 137",
      "similarity": 92
    }
  ],
  "issues": [
    {
      "category": "tls",
      "severity": "high",
      "field": "ja3",
      "expected": "profile value",
      "actual": "client value",
      "message": "TLS fingerprint differs from the closest browser profile."
    }
  ]
}
```

## Future Integrations

- MCP server for AI agents.
- LSP diagnostics for client configuration files.
- CI/CD regression testing.
- Exportable profile bundles.
- Additional TLS analyzers.
- HTTP/2 frame and settings analyzers.
- HAR import/export.
- mitmproxy or pcap import.

## Success Criteria

A developer can:

1. Record a Chrome profile.
2. Send a Scrapy request to `/gate`.
3. See the closest browser match, similarity score, and most significant differences.
4. Use the JSON report to iteratively improve the client.

An AI agent can:

1. Read the JSON report.
2. Modify client configuration.
3. Retest automatically.
4. Track similarity improvements over time.
