// Package api layers desktop-only endpoints on top of the lab chi router.
// The lab's routes stay byte-identical; this wrapper claims the subtrees
// that only exist on this device: /api/collector/* and /api/quarantine*.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"aegis/internal/intel"
	"aegis/service/internal/collector"
	"aegis/service/internal/feeds"
	"aegis/service/internal/store"
)

// intelKeyStatus is what the UI sees: never a full key, always a masked
// preview plus where the key came from.
type intelKeyStatus struct {
	Provider string `json:"provider"`
	EnvKey   string `json:"envKey"`
	Kind     string `json:"kind"`
	Keyed    bool   `json:"keyed"`
	Source   string `json:"source,omitempty"`
	Preview  string `json:"preview,omitempty"`
}

// Local serves the merged route surface for the desktop pipe.
type Local struct {
	Lab       http.Handler
	DB        *store.DB
	Collector *collector.Collector
	Started   time.Time
	Version   string

	// Vault operations run through the engine's runner (direct or elevated
	// helper). Nil hooks degrade to ledger-only responses.
	RestoreItem func(ctx context.Context, item store.QuarantineItem) error
	DiscardItem func(ctx context.Context, item store.QuarantineItem) error

	// LiveProcesses serves the machine's real-time process table (nil when
	// collection is disabled).
	LiveProcesses func(ctx context.Context) ([]collector.LiveProcess, error)

	// credUserID + credEmail identify the local user for the API credential.
	credUserID string
	credEmail  string

	// API-token hooks into the shared lab server (settings-managed machine
	// token; nil hooks degrade to 501 like the vault operations).
	EnsureServiceUser func(ctx context.Context) error
	SetAPIToken       func(token string)
}

// SetCredentialUser wires the local user identity used for the API credential.
func (l *Local) SetCredentialUser(userID, email string) {
	l.credUserID = userID
	l.credEmail = email
}

func (l *Local) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/collector/status" && r.Method == http.MethodGet:
		l.collectorStatus(w, r)
		return
	case path == "/api/processes/live" && r.Method == http.MethodGet:
		l.processesLive(w, r)
		return
	case path == "/api/quarantine" && r.Method == http.MethodGet:
		l.quarantineList(w, r)
		return
	case path == "/api/exclusions" && r.Method == http.MethodGet:
		l.exclusionsList(w, r)
		return
	case path == "/api/exclusions" && r.Method == http.MethodPost:
		l.exclusionsCreate(w, r)
		return
	case strings.HasPrefix(path, "/api/exclusions/") && r.Method == http.MethodDelete:
		l.exclusionsDelete(w, r)
		return
	case path == "/api/credential" && r.Method == http.MethodGet:
		l.credentialGet(w, r)
		return
	case path == "/api/credential/rotate" && r.Method == http.MethodPost:
		l.credentialRotate(w, r)
		return
	case path == "/api/publishers" && r.Method == http.MethodGet:
		out, err := l.DB.ListPublishers(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
		return
	case path == "/api/publishers" && r.Method == http.MethodDelete:
		if err := l.DB.ClearPublishers(r.Context()); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	case path == "/api/feeds" && r.Method == http.MethodGet:
		cfg, err := feeds.LoadConfig(r.Context(), l.DB)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// mask the token in responses
		if len(cfg.AuthentikToken) > 6 {
			cfg.AuthentikToken = cfg.AuthentikToken[:4] + "..." + cfg.AuthentikToken[len(cfg.AuthentikToken)-2:]
		}
		writeJSON(w, http.StatusOK, cfg)
		return
	case path == "/api/feeds" && r.Method == http.MethodPost:
		var cfg feeds.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// an incoming masked token means "keep the stored one"
		if strings.Contains(cfg.AuthentikToken, "...") {
			if old, err := feeds.LoadConfig(r.Context(), l.DB); err == nil {
				cfg.AuthentikToken = old.AuthentikToken
			}
		}
		if err := feeds.SaveConfig(r.Context(), l.DB, cfg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	case path == "/api/entities" && r.Method == http.MethodGet:
		out, err := l.DB.ListEntities(r.Context(), r.URL.Query().Get("type"), r.URL.Query().Get("q"), 200)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
		return
	case path == "/api/entities/events" && r.Method == http.MethodGet:
		key := r.URL.Query().Get("key")
		if key == "" {
			writeErr(w, http.StatusBadRequest, "key query parameter required")
			return
		}
		out, err := l.DB.EntityEvents(r.Context(), key, 50)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
		return
	case path == "/api/sysmon/status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, SysmonStatus(r.Context()))
		return
	case path == "/api/sysmon/install" && r.Method == http.MethodPost:
		if err := SysmonInstallAsync(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
		return
	case path == "/api/token" && r.Method == http.MethodGet:
		l.tokenGet(w, r)
		return
	case path == "/api/token/rotate" && r.Method == http.MethodPost:
		l.tokenRotate(w, r)
		return
	case path == "/api/data/purge-findings" && r.Method == http.MethodPost:
		l.purgeFindings(w, r)
		return
	case strings.HasSuffix(path, "/restore") && strings.HasPrefix(path, "/api/quarantine/") && r.Method == http.MethodPost:
		l.quarantineRestore(w, r)
		return
	case strings.HasSuffix(path, "/delete") && strings.HasPrefix(path, "/api/quarantine/") && r.Method == http.MethodPost:
		l.quarantineDelete(w, r)
		return
	case path == "/api/intel/keys" && r.Method == http.MethodGet:
		l.intelKeysStatus(w, r)
		return
	case path == "/api/intel/keys" && r.Method == http.MethodPost:
		l.intelKeySave(w, r)
		return
	case strings.HasPrefix(path, "/api/intel/keys/") && r.Method == http.MethodDelete:
		l.intelKeyDelete(w, r)
		return
	case strings.HasSuffix(path, "/test") && strings.HasPrefix(path, "/api/intel/keys/") && r.Method == http.MethodPost:
		l.intelKeyTest(w, r)
		return
	case strings.HasSuffix(path, "/test") && strings.HasPrefix(path, "/api/webhooks/") && r.Method == http.MethodPost:
		l.webhookTest(w, r)
		return
	}
	l.Lab.ServeHTTP(w, r)
}

/* ---- TI provider keys (dashboard-entered, DPAPI at rest) ---- */

var intelKindByEnv = map[string]string{
	"ABUSEIPDB_API_KEY": "abuseipdb",
	"OTX_API_KEY":       "otx",
	"THREATFOX_API_KEY": "threatfox",
	"VT_API_KEY":        "vt",
}

func settingKeyForKind(kind string) string { return "tikey:" + kind }

func (l *Local) intelKeysStatus(w http.ResponseWriter, r *http.Request) {
	out := []intelKeyStatus{}
	for _, p := range intel.Providers() {
		st := intelKeyStatus{Provider: p.Name, EnvKey: p.EnvKey, Kind: p.Kind}
		if enc, err := l.DB.GetSetting(r.Context(), settingKeyForKind(p.Kind)); err == nil && enc != "" {
			if plain, derr := DecryptKey(enc); derr == nil && plain != "" {
				st.Keyed = true
				st.Source = "dashboard"
				st.Preview = maskKey(plain)
			}
		}
		if !st.Keyed {
			if env := os.Getenv(p.EnvKey); env != "" {
				st.Keyed = true
				st.Source = "env"
				st.Preview = maskKey(env)
			}
		}
		out = append(out, st)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": len(out)})
}

func (l *Local) intelKeySave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind string `json:"kind"`
		Key  string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Key = strings.TrimSpace(in.Key)
	if _, known := intelKindByEnv[envKeyForKind(in.Kind)]; !known {
		writeErr(w, http.StatusBadRequest, "unknown provider kind")
		return
	}
	if in.Key == "" {
		writeErr(w, http.StatusBadRequest, "key is empty")
		return
	}
	enc, err := EncryptKey(in.Key)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt: "+err.Error())
		return
	}
	if err := l.DB.SetSetting(r.Context(), settingKeyForKind(in.Kind), enc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "kind": in.Kind})
}

func (l *Local) intelKeyDelete(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimPrefix(r.URL.Path, "/api/intel/keys/")
	if _, known := intelKindByEnv[envKeyForKind(kind)]; !known {
		writeErr(w, http.StatusBadRequest, "unknown provider kind")
		return
	}
	if err := l.DB.DeleteSetting(r.Context(), settingKeyForKind(kind)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": "true"})
}

func (l *Local) intelKeyTest(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/intel/keys/"), "/test")
	envKey := envKeyForKind(kind)
	if envKey == "" {
		writeErr(w, http.StatusBadRequest, "unknown provider kind")
		return
	}
	// stored key first, env fallback - same order the resolver uses
	key := ""
	if enc, err := l.DB.GetSetting(r.Context(), settingKeyForKind(kind)); err == nil && enc != "" {
		if plain, derr := DecryptKey(enc); derr == nil {
			key = plain
		}
	}
	if key == "" {
		key = os.Getenv(envKey)
	}
	if err := intel.TestKey(r.Context(), kind, key); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ResolveIntelKey is the resolver installed on intel: dashboard keys win,
// env vars are the fallback.
func (l *Local) ResolveIntelKey(envKey string) (string, bool) {
	kind := intelKindByEnv[envKey]
	if kind != "" {
		if enc, err := l.DB.GetSetting(context.Background(), settingKeyForKind(kind)); err == nil && enc != "" {
			if plain, derr := DecryptKey(enc); derr == nil && plain != "" {
				return plain, true
			}
		}
	}
	if v := os.Getenv(envKey); v != "" {
		return v, true
	}
	return "", false
}

func envKeyForKind(kind string) string {
	for envKey, k := range intelKindByEnv {
		if k == kind {
			return envKey
		}
	}
	return ""
}

func maskKey(key string) string {
	if len(key) <= 4 {
		return "----"
	}
	return "----" + key[len(key)-4:]
}

func (l *Local) collectorStatus(w http.ResponseWriter, r *http.Request) {
	st, err := l.DB.CollectorStatus(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type status struct {
		store.CollectorStatus
		EventsPerMin float64 `json:"eventsPerMin"`
		UptimeSec    int64   `json:"uptimeSec"`
		Version      string  `json:"version"`
	}
	out := status{CollectorStatus: st, UptimeSec: int64(time.Since(l.Started).Seconds()), Version: l.Version}
	// events/min over the last 5 minutes of ingest
	cutoff := store.FromTime(time.Now().Add(-5 * time.Minute))
	var recent int64
	if err := l.DB.SQL().QueryRowContext(r.Context(),
		`SELECT count(*) FROM events WHERE ingested_at > ?`, cutoff).Scan(&recent); err == nil {
		out.EventsPerMin = float64(recent) / 5
	}
	writeJSON(w, http.StatusOK, out)
}

func (l *Local) processesLive(w http.ResponseWriter, r *http.Request) {
	if l.LiveProcesses == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "capturedAt": time.Now().UTC().Format(time.RFC3339), "note": "telemetry collection disabled"})
		return
	}
	items, err := l.LiveProcesses(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"total":      len(items),
		"capturedAt": time.Now().UTC().Format(time.RFC3339),
	})
}

// webhookTest fires a signed sample payload at one configured webhook - the
// end-to-end check for the SOAR integration (receiver + secret + URL).
func (l *Local) webhookTest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/webhooks/"), "/test")
	code, err := l.DB.TestWebhook(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "status": code, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": code})
}

// purgeFindings clears detections + incidents (admin data reset). The audit
// ledger records the reset so the hash chain stays intact.
func (l *Local) purgeFindings(w http.ResponseWriter, r *http.Request) {
	dets, incs, err := l.DB.PurgeFindings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = l.DB.AppendAudit(r.Context(), "", "system", "DATA_RESET",
		fmt.Sprintf("detections: %d, incidents: %d", dets, incs), "success", "127.0.0.1")
	writeJSON(w, http.StatusOK, map[string]any{
		"cleared":    map[string]any{"detections": dets, "incidents": incs},
		"note":       "events, rules, settings and the audit ledger were kept",
	})
}

func (l *Local) exclusionsList(w http.ResponseWriter, r *http.Request) {
	items, err := l.DB.ListExclusions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (l *Local) exclusionsCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind string `json:"kind"`
		Value string `json:"value"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Value = strings.TrimSpace(in.Value)
	switch in.Kind {
	case "image", "path", "hash":
	default:
		writeErr(w, http.StatusBadRequest, "kind must be image, path or hash")
		return
	}
	if in.Value == "" {
		writeErr(w, http.StatusBadRequest, "value is required")
		return
	}
	ex, err := l.DB.CreateExclusion(r.Context(), in.Kind, in.Value, strings.TrimSpace(in.Note))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ex)
}

func (l *Local) exclusionsDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/exclusions/")
	if err := l.DB.DeleteExclusion(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			writeErr(w, http.StatusNotFound, "exclusion not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": "true"})
}

func (l *Local) quarantineList(w http.ResponseWriter, r *http.Request) {
	items, err := l.DB.ListQuarantine(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (l *Local) quarantineRestore(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/quarantine/"), "/restore")
	item, err := l.DB.QuarantineByID(r.Context(), id)
	if err != nil {
		status := http.StatusInternalServerError
		if err == store.ErrNotFound {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if item.RestoredAt != nil {
		writeErr(w, http.StatusConflict, "already restored")
		return
	}
	if l.RestoreItem != nil {
		if err := l.RestoreItem(r.Context(), item); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := l.DB.MarkQuarantineRestored(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored", "path": item.OriginalPath})
}

func (l *Local) quarantineDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/quarantine/"), "/delete")
	item, err := l.DB.QuarantineByID(r.Context(), id)
	if err != nil {
		status := http.StatusInternalServerError
		if err == store.ErrNotFound {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if item.RestoredAt == nil && l.DiscardItem != nil {
		// destroy the only copy - explicit, audited via the response row
		if err := l.DiscardItem(r.Context(), item); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := l.DB.DeleteQuarantine(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": "true"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
