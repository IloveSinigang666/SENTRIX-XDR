# Aegis EDR — Interactive UI Mockup

A fully clickable, browser-based mockup of an Endpoint Detection & Response platform, built for the BLUE security lab. Every value is **synthetic and safe**: alerts, hosts, IOCs and audit entries are generated from a seeded PRNG so the demo behaves identically on every reload. Nothing leaves your machine and no security tooling is contacted.

![Overview](../screenshots/01-overview.png)

## Quick start

```bash
npm install
npm run dev        # http://localhost:5173
```

Production build + preview:

```bash
npm run build      # tsc -b && vite build  (strict TypeScript, zero errors)
npm run preview    # serves dist/ on http://127.0.0.1:4173
```

Smoke test (requires `npx playwright install chromium` once):

```bash
npm test           # logs in, visits every page, exercises an interaction per page, asserts zero console errors
```

## Demo accounts

Pick any of the three prefilled roles on the login screen — RBAC differences apply immediately across every page.

| Account | Role | Can do |
|---|---|---|
| `t.reyes@corp.local` | **admin** | Everything, including user management, enrollment codes and the audit ledger |
| `m.chen@corp.local` | **analyst** | Triage, investigate, propose **and approve** response actions |
| `j.walker@corp.local` | **viewer** | Read-only across every page (mutations disabled) |

You can also switch role live from the user menu (top right) without signing out.

## Try this

A guided tour of the interactions that are actually wired up:

| # | Page | Try this | What happens |
|---|---|---|---|
| 1 | **Overview** | Click **Simulate tick** | A telemetry batch is ingested; the activity feed, event count and charts move |
| 2 | **Overview** | Switch the range `24h / 7d / 30d` | Trend chart and stats re-aggregate from the seeded detection history |
| 3 | **Endpoints** | Search `SRV`, then click any row | Opens the endpoint dossier with risk, health, agent and telemetry detail |
| 4 | **Endpoint detail** | Click **Run diagnostics** | A step-by-step simulated diagnostic runs in the log console, audited + toasted |
| 5 | **Endpoint detail** | **Isolate host** → confirm, then **Lift isolation** | Isolation pill + status change, notification, audit entry; reversible |
| 6 | **Endpoint detail → Processes** | Click `rsash.exe` (unsigned) | Process inspector shows network activity, related detections, propose-termination |
| 7 | **Detection Center** | Click `DET-1201`, change status, add a note | Status pill updates, note is timestamped, everything cascades to audit |
| 8 | **Detection Center** | Click **Escalate to incident** | Creates a new incident, links the detection, navigates you to Incidents |
| 9 | **Process Explorer** | Filter `rsash`, click the node | Tree highlights ancestors/descendants; inspector shows C2 beacon context |
| 10 | **Event Explorer** | Click any row → **copy JSON**; press **Save search** | Full event payload drawer; saved searches persist as chips for the session |
| 11 | **Incidents** | Tick remediation checklist items; change status | Progress bar, timeline and audit entries update; owner sees the state |
| 12 | **Threat Intelligence** | Enrichment tab → enrich `185.220.101.47` | Simulated multi-provider fan-out returns a malicious verdict with context |
| 13 | **Threat Intelligence** | Providers tab → **Sync** | Simulated feed sync that can degrade to mirror quota exhaustion |
| 14 | **Detection Rules** | Open a rule → **Validate**, then **Test against samples** | Streaming validation result and a rule-test log over 60 recorded samples |
| 15 | **Detection Rules** | Toggle a rule off/on | Versioned rule state change with audit + notification |
| 16 | **Response Center** | **Approve & execute** a pending proposal | Watch the step-by-step execution progress (survives navigation) |
| 17 | **Response Center** | **New proposal** → pick endpoint, submit | Enters the approval queue; a second responder must approve it |
| 18 | **Agent Management** | **Generate enrollment code** | A code is minted and a simulated device checks in ~7 s later |
| 19 | **Agent Management** | **Revoke** an agent (admin) | Confirmation modal, endpoint goes offline, audit entry written |
| 20 | **Reports** | **Generate report**, open it, **Download .txt** | Simulated render pipeline, then a real text artefact downloads |
| 21 | **Audit Log** (admin) | Click any row | Full entry drawer: actor, IP, prev-hash → hash chain visualisation |
| 22 | **Audit Log** (admin) | Watch the **Chain integrity** card | Every entry is re-verified against the recomputed hash chain on render |
| 23 | **Settings** | Toggle **Light** theme; sign out & back in | Theme persists to localStorage across sessions |
| 24 | **Settings → Users & RBAC** | Switch to viewer, try adding a user | Buttons disable and pages guard themselves per role |
| 25 | **Anywhere** | Press `Ctrl/⌘ + K` | Command palette searching endpoints, detections, incidents, rules, IOCs |

## What is wired vs. out of scope

**Fully wired (state, cascades, persistence for the session):**

- All 13 pages render from a single typed Zustand store shaped like future API DTOs
- Every mutation cascades: **toast → notification feed → hash-chained audit entry**
- Simulated async jobs (diagnostics, response execution, feed syncs, enrollment check-in, report rendering) run on timers inside the store and **keep progressing while you navigate**
- TanStack Query polling (~6 s) drives a live telemetry generator: new events, drifting endpoint metrics, occasional new detections
- RBAC gating (disabled buttons + route guards) for admin / analyst / viewer
- Dark / light theme persisted to localStorage; range switchers, filters, sorting, CSV exports, copy-to-clipboard
- Command palette (`Ctrl/⌘ K`) across five entity types
- Login screen with three prefilled demo roles

**Deliberately out of scope (labelled SIM in the UI):**

- No real backend, agent, or network calls — all data is synthetic and resets on reload
- No real authentication, SSO, or credential storage
- No real EDR actions: isolation, termination, quarantine never touch a machine
- No email/SIEM/ticketing delivery for reports and schedules (display only)
- Desktop notifications, reduce-motion and density toggles are display-only
- Hash chain uses an FNV-1a demo digest, not SHA-256 with external anchoring

## Architecture

```
frontend/
├── src/
│   ├── mock/          # seeded synthetic data + generators, shaped like API DTOs
│   │   ├── types.ts   # all DTO interfaces (Endpoint, Detection, Incident, …)
│   │   ├── seed.ts    # deterministic seed data (mulberry32 PRNG)
│   │   ├── api.ts     # simulateTick, enrichIoc — the "API layer" to swap later
│   │   └── constants.ts
│   ├── stores/        # zustand: ui (session/theme/toasts), data (domain + cascades)
│   ├── components/    # ui primitives, DataTable, ProcessTree, shell/ (sidebar, topbar, ⌘K)
│   ├── features/      # one folder per page (13 pages)
│   └── lib/           # rbac, time, csv, download, uid, cn
├── tests/             # Playwright smoke test + screenshot capture
└── playwright.config.ts
```

**Stack:** React 19 · Vite · TypeScript (strict, `noUnusedLocals`) · Tailwind v4 (semantic tokens, dark/light) · Zustand · TanStack Query · React Router · Recharts · Lucide.

The seam for a real integration is `src/mock/api.ts`: replace `simulateTick` with a polling fetch and the stores/pages continue to work unchanged.

## Screenshots

Flagship captures live in [`../screenshots/`](../screenshots):

| File | Page |
|---|---|
| `01-overview.png` | Overview — posture stats, trend chart, live activity |
| `02-endpoint-detail.png` | Endpoint detail — risk, agent, actions |
| `03-detection-center.png` | Detection Center — alert queue + investigation panel |
| `04-process-explorer.png` | Process Explorer — process tree + inspector |
| `05-incidents.png` | Incidents — queue, timeline, remediation checklist |
| `06-response-center.png` | Response Center — approvals, execution progress |
| `07-threat-intel.png` | Threat Intelligence — IOCs, providers, enrichment |

Regenerate them with the preview server running:

```bash
npx playwright test tests/screenshots.spec.ts
```
