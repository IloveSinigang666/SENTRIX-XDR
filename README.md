# SENTRIX-XDR — BLUE Security Lab

An Endpoint Detection & Response platform, built in phases: design mockup first, then real components — and finally a **standalone Windows desktop app** you can download and install, no Docker/Postgres/browser required.

## Desktop app (Windows)

The product ships as `SENTRIX-XDR_0.1.0_x64-setup.exe` (NSIS, per-machine): a Tauri shell + a local Go control plane. **No TCP listener, no browser, no Docker** — the UI talks to the service over `\\.\pipe\aegis-edr-control` only.

```powershell
# build the installer (web bundle + Go service + helper + NSIS)
cd desktop; npm install; npm run build
# → desktop/src-tauri/target/release/bundle/nsis/SENTRIX-XDR_0.1.0_x64-setup.exe
```

What the installer does: registers `aegis-edr` as an auto-start LocalSystem
service (`aegis-service.exe svc install`, interactive users may start/stop but
not reconfigure) and starts it. The uninstaller lifts containment, removes the
firewall rules and deletes the service; the SQLite database and the quarantine
vault under `%ProgramData%\AegisEDR` are kept.

Run it without installing: `desktop/src-tauri/target/release/aegis-edr-desktop.exe`
(starts the service from `resources\` in console mode if none is running —
first response action triggers one UAC prompt for the elevated helper).

| Piece | What it is |
|---|---|
| `service/cmd/aegis-service` | local control plane: SQLite (WAL) store, full dashboard API over the named pipe, telemetry collector (shared agent loop), detection engine (10 s + run-on-ingest), real response actions, 14 d / 2 GiB retention |
| `service/cmd/aegis-action` | elevated helper (UAC): firewall isolation, process kill, AES-GCM quarantine vault, account disable — spawned only when the service itself is unelevated |
| `desktop/src-tauri` | frameless Tauri shell; every API call is one length-prefixed JSON frame on the pipe |
| `frontend/` | the React dashboard (same codebase serves the lab web build) |

Telemetry: Sysmon (primary) + Security/System/Application channels + live
process-table and TCP snapshots; bookmarks survive restarts. Detections:
the 5 seeded rules + IOC list evaluate in-process; ≥2 open detections
correlate into one incident. Response: isolate (firewall, 4 h auto-revert),
kill process (image + creation-time verified), quarantine (AES-256-GCM
vault), disable local account (RID 500/501 + last-admin guards).

> Signed binaries: SmartScreen will warn on unsigned installers. Attach a
> code-signing certificate (Azure Trusted Signing or an OV/EV cert) before
> public distribution.

## Lab platform (Phases 0–5)

| Phase | Scope | Status |
|---|---|---|
| 0 — Design mockup | Interactive mockup of all 13 dashboard pages — visual design + UX validation before real code | ✅ **Done** (`frontend/` — 13 pages, strict TS build, zero-console-error Playwright suite, 7 screenshots) |
| 1 — Foundation | Repo scaffolding, Docker Compose (Postgres 15), DB schema + migrations, Go API (auth, RBAC, JWT), enrollment API, dashboard shell, Overview + Endpoints backed by real DB, `tools/eventgen` synthetic data | ✅ **Done** |
| 2 — Endpoint Monitoring | Windows agent (heartbeats, host metrics, real Windows Event Log collection via wevtapi: Sysmon/Security/System/Application), ingest pipeline, Event Explorer + endpoint detail live | ✅ **Done** (`agent/`) |
| 3 — Detection | Rule engine (event match + volume thresholds), Sigma-lite import, IOC matching, risk scoring, live Detection Center + Rules pages | ✅ **Done** |
| 4 — Investigation | Correlation engine (detections → incidents), incidents workspace (status/notes), process graph from stored events, live reports from real tables | ✅ **Done** |
| 5 — Intelligence & Integration | TI enrichment (AbuseIPDB/OTX when keyed, SIM fallback), simulated Response Center with approval gate + real isolate flag, SIEM CSV exports, HMAC webhooks, ingest benchmark (~30k events/s), security review (`SECURITY.md`) | ✅ **Done** |
| 6 — Native desktop app | Pipe-only control plane, SQLite store, collector, detection engine, real response suite + elevated helper, NSIS installer | ✅ **Done** (`service/`, `desktop/`) |

**Locked decisions:** Postgres via Docker Compose · full RBAC from day one · synthetic event generator from Phase 1 (clearly labeled lab data, never mixed with real telemetry) · mockup→build order.

## Repository layout

```
EDR/
├── frontend/            # React 19 + Vite dashboard (13 pages, mock demo mode + live-API mode)
├── backend/             # Go control-plane API (lab: Postgres + chi router over TCP)
│   ├── cmd/aegis-api/   #   entrypoint (migrate + seed + detection engine + serve)
│   └── internal/        #   api, store (pgx), migrate, detect (engine + sigma), respond, intel, config
├── service/             # Desktop control plane (SQLite + named pipe, no TCP)
│   ├── cmd/aegis-service/ # console / Windows service / NSIS hook entrypoints
│   ├── cmd/aegis-action/  # elevated response helper (UAC)
│   └── internal/        #   store (sqlite), api (desktop routes), bridge, pipe, collector, actions
├── agent/               # Windows agent (shared RunLoop reused by the desktop collector)
├── desktop/             # Tauri shell + build scripts + NSIS installer hooks
├── tools/eventgen/      # synthetic host + telemetry generator (lab data, is_synthetic=true)
├── deploy/              # docker-compose.yml (Postgres 15) - data dir gitignored
│   └── sysmon/          # Sysmon config + installer (optional richer telemetry)
├── screenshots/         # flagship page captures
└── SECURITY.md          # Phase 5 security review
```

## Running Phase 1 end-to-end

Prerequisites: Docker Desktop, Go 1.27+, Node 24+.

```powershell
# 1. Postgres 15
cd deploy; docker compose up -d; cd ..

# 2. API on :8081 (applies migrations, seeds demo users)
cd backend; go build -o bin\aegis-api.exe ./cmd/aegis-api; .\bin\aegis-api.exe; cd ..

# 3. Synthetic lab hosts + telemetry (optional, clearly flagged is_synthetic=true)
cd tools\eventgen; go run . -hosts 5 -interval 3s; cd ..

# 4. Dashboard
cd frontend; npm run dev      # login → tick "Connect to live API" → t.reyes@corp.local / aegis-demo
```

### Optional: Sysmon telemetry (recommended)

The agent reads `Microsoft-Windows-Sysmon/Operational` automatically whenever
the channel exists (it re-probes channels at startup). Install Sysmon with the
bundled tuned config from an elevated shell:

```powershell
cd deploy\sysmon
.\install-sysmon.ps1          # downloads Sysmon, installs with sysmon-config.xml,
                              # restarts AegisAgent so it starts collecting
.\install-sysmon.ps1 -Uninstall
```

Sysmon Event ID 1 adds SHA-256 hashes, parent GUIDs, command lines and
integrity levels to the process graph; DNS (EID 22) and network (EID 3) events
feed the detection engine. Without Sysmon the agent falls back to Security
4688 events plus its own live process-table snapshots. To tune the noise
filters, edit `deploy\sysmon\sysmon-config.xml` and apply with
`sysmon64.exe -c <config>`.

### Demo accounts (seeded by the API on first boot)

| Email | Role | Password |
|---|---|---|
| `t.reyes@corp.local` | admin | `aegis-demo` |
| `m.chen@corp.local` | analyst | `aegis-demo` |
| `j.walker@corp.local` | viewer | `aegis-demo` |

> Lab-only credentials. RBAC is enforced server-side: enrollment-code management is admin-only; reads are viewer+.

### API surface (Phase 1)

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /healthz` | — | liveness + DB ping |
| `POST /api/auth/login` | — | email/password → JWT (12 h) |
| `GET /api/me` | user JWT | current session user |
| `GET /api/overview/stats` | user JWT | fleet counts, avg risk, 24 h event histogram, groups |
| `GET /api/endpoints[/{id}]` | user JWT | inventory + filters (`q`, `status`, `group`, `health`) |
| `GET /api/events` | user JWT | raw event stream (`endpointId`, `type`, `q`, paging) |
| `POST /api/enrollment/codes` | admin JWT | mint single-use code (30 min TTL default) |
| `GET/DELETE /api/enrollment/codes[/{code}]` | admin JWT | list / revoke |
| `POST /api/enrollment/redeem` | code itself | enroll host → endpoint + one-time agent token |
| `POST /api/agent/heartbeat` | agent token | liveness + host metrics |
| `POST /api/agent/events` | agent token | real telemetry ingest (`is_synthetic=false`) |
| `POST /api/ingest/events` · `/api/ingest/heartbeat` | service token | eventgen plane — forced `is_synthetic=true` |

Configuration via env: `AEGIS_PORT` (8081), `AEGIS_DATABASE_URL`, `AEGIS_JWT_SECRET`, `AEGIS_INGEST_TOKEN`, `AEGIS_FRONTEND_URL`. Dev defaults are insecure by design — override before any real deployment.

### Verification

```powershell
cd frontend
npx playwright test          # 3 suites: dashboard smoke (13 pages), screenshots, live-API round-trip
```

The live-API suite logs in through the real JWT flow and exercises Overview, Endpoints, endpoint detail, Event Explorer, Detection Center, Rules, Incidents, Reports, Response Center, Threat Intel enrichment and Agent Management against the live server — asserting zero console errors. Playwright builds and starts both the dashboard preview and the Go API itself, then tears both down.

## Notes

- Port 8081 is used for the API because the SOAR project's backend occupies 8080; vite dev falls back to 5174 when SOAR's dev server holds 5173 (both origins are CORS-allowed).
- The frontend keeps its full mock-data demo mode: sign in without the live-API checkbox for the 13-page interactive tour (see `frontend/README.md`).
