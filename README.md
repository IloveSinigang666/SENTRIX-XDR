# SENTRIX-XDR — BLUE Security Lab

An Endpoint Detection & Response platform with real telemetry collection,
detection rules, incident correlation, and response actions (firewall
isolation, process kill, AES-GCM quarantine).

![XDR dashboard](XDR.png)

## Download

Grab the latest installer (`*-setup.exe`) from the
[Releases page](https://github.com/IloveSinigang666/SENTRIX-XDR/releases).
It's unsigned, so Windows SmartScreen will warn — choose **More info → Run anyway**.

Or clone and build it yourself:

```powershell
git clone https://github.com/IloveSinigang666/SENTRIX-XDR.git
cd SENTRIX-XDR
```

Then follow the **Desktop app** section below.

## Desktop app (Windows)

Standalone install — no Docker, no browser, no TCP listener. The UI talks to
the local Go control plane over a named pipe.

```powershell
cd desktop; npm install; npm run build
# → desktop/src-tauri/target/release/bundle/nsis/SENTRIX-XDR_0.1.0_x64-setup.exe
```

The installer registers an auto-start LocalSystem service and starts it.
To run without installing:
`desktop/src-tauri/target/release/aegis-edr-desktop.exe`

## Lab stack (web dashboard + Postgres)

Prerequisites: Docker Desktop, Go 1.27+, Node 24+.

```powershell
cd deploy; docker compose up -d; cd ..
cd backend; go build -o bin\aegis-api.exe ./cmd/aegis-api; .\bin\aegis-api.exe; cd ..
cd frontend; npm install; npm run dev
```

Login (tick **Connect to live API**): `t.reyes@corp.local` / `aegis-demo`
(admin; analyst and viewer accounts are seeded too). Without the checkbox
you get the full mock-data demo tour.

Optional: install Sysmon from an elevated shell with
`deploy\sysmon\install-sysmon.ps1` for richer telemetry (hashes, DNS, network).

## Layout

| Path | What it is |
|---|---|
| `desktop/` | Tauri shell + NSIS installer |
| `service/` | Desktop control plane (SQLite, named-pipe API, collector, detection engine, response actions) |
| `agent/` | Windows agent (Windows Event Log / Sysmon collection) |
| `frontend/` | React dashboard |
| `backend/` | Lab API (Postgres + chi over TCP) |
| `deploy/` | Docker Compose + Sysmon config |
| `tools/eventgen/` | Synthetic telemetry generator (lab data) |

## Security

Read [SECURITY.md](SECURITY.md) before any real deployment — it lists the
known gaps (dev-only secrets, no TLS, lab-only credentials).

## License

[MIT](LICENSE)
