# Security Review — Aegis EDR (BLUE lab)

Scope: Phases 0–5 as delivered in this repository. This review covers the
control-plane API, the Windows agent, the dashboard, and the lab tooling.

## 1. Authentication & sessions

- **Password storage**: bcrypt (default cost). Login runs a dummy bcrypt
  comparison for unknown users to reduce user-enumeration timing signals.
- **Sessions**: HS256 JWT, 12 h expiry, claims `sub/email/name/role`. The
  token is verified per request; disabled users are rejected at parse time.
- **Findings / gaps**:
  - `AEGIS_JWT_SECRET` has a documented insecure dev default. **Action before
    any real deployment:** set a 32+ byte random secret; consider asymmetric
    keys (EdDSA) if multiple services verify tokens.
  - No refresh-token or revocation story: a stolen 12 h token is valid until
    expiry. Acceptable for the lab; production needs refresh + server-side
    revocation (e.g. token version column).
  - Passwords are seeded `aegis-demo` for all accounts — force rotation on
    first real login.

## 2. Authorization (RBAC)

- Hierarchy `viewer < analyst < admin` enforced in `requireRole` middleware;
  writes are analyst+, enrollment codes / webhooks deletion / bench are admin.
- **Gaps**: no per-object ACLs (any analyst can triage any detection); no
  audit trail on the API side for role changes (no user management API yet —
  users are seeded only).

## 3. Agent plane

- Enrollment: single-use code (30 min TTL), redeem → endpoint row + one-time
  agent token; only the SHA-256 hash of the token is stored; the plaintext is
  shown once at redeem time.
- Agent → server: TLS depends on deployment (plain HTTP on localhost in the
  lab). Heartbeats update `status`/metrics only for the token's own endpoint;
  agents cannot read data.
- **Gaps**: no agent-token rotation endpoint; agent tokens never expire;
  heartbeat replay within the token's lifetime is possible (no nonce).

## 4. Ingest & injection safety

- All SQL uses parameterized pgx queries; no string concatenation of user
  input into SQL (grep-verified). Event payloads are stored as JSONB and only
  rendered client-side — React escapes by default, so stored-XSS risk is low;
  the one `dangerouslySetInnerHTML`-free rule is enforced (grep-verified).
- Event type/label are free text — size-limited by the 4 MiB body cap and
  5000-item batch cap. **Gap:** no per-field length validation on ingest.

## 5. Response actions (simulated)

- Approval gate: an action cannot be executed by its proposer alone only by
  convention (any analyst can approve, including the proposer). **Gap for
  production:** enforce two-person integrity (proposer ≠ approver).
- The isolate kind flips `endpoints.isolated` only — verified: no OS/firewall
  calls exist in the codebase (grep: no `netsh`, no `wevtapi` writes outside
  the agent's read path).

## 6. Integrations

- **Webhooks**: HMAC-SHA256 signature header (`X-Aegis-Signature`) over the
  raw body with a per-webhook secret; 3 s timeout; failures logged and
  counted, never fatal. **Gap:** SSRF surface — webhook URLs are arbitrary
  (an analyst can point one at internal services). Restrict schemes/hosts
  before production.
- **TI enrichment**: outbound calls only to fixed hosts (AbuseIPDB, OTX) when
  keys are set; responses are size-capped (1 MiB) and decoded into typed
  structs. Provider keys are read from the environment, never stored in the
  database.
- **Exports**: CSV is generated server-side with quoting of the free-text
  label field; formula-injection (cells starting with `=`) is **not**
  neutralized — flag for any real SIEM hand-off.

## 7. Transport & deployment

- CORS is a fixed allow-list (dashboard dev/preview origins); credentials are
  not allowed. **Gap:** in the lab everything is plain HTTP — deploy behind
  TLS with HSTS, and bind Postgres to an internal network only (compose
  currently publishes 5432 to the host).

## 8. Lab-data hygiene

- Synthetic telemetry is stored with `is_synthetic = true` and every surface
  (agent, eventgen, exports, UI) labels origin. The eventgen cannot write
  through the agent plane (service token forced synthetic) — verified in
  `handleIngest`.

## 9. Recommendations before leaving the lab

1. Set real `AEGIS_JWT_SECRET` / `AEGIS_INGEST_TOKEN`; rotate the demo
   accounts.
2. TLS everywhere; bind Postgres to the compose network.
3. Two-person rule for response approval; webhook URL allow-list.
4. Rate-limit login + ingest; add request body field-length validation.
5. Agent token rotation + expiry; heartbeat nonce.
6. CSV formula-injection neutralization for exports.
