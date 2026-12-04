package store

// Response actions, webhooks and bench - SQLite port of
// server/internal/store/integration.go. The response engine's write paths
// (Insert/Start/Reject/State/Bump/Complete/Isolated) mirror the Postgres
// implementation in server/internal/store/respond.go.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
)

/* ---------------- response actions ---------------- */

func (s *DB) ListResponseActions(ctx context.Context, status string) ([]ResponseAction, error) {
	where := "WHERE TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += " AND ra.status = ?"
	}
	rows, err := s.sql.QueryContext(ctx, `SELECT ra.id, ra.kind, ra.endpoint_id, ep.hostname, ra.title,
		ra.detail, ra.status, ra.steps, ra.step_idx, CAST(COALESCE(ra.params, '{}') AS BLOB), COALESCE(ra.error, ''),
		ra.proposed_by, ra.decided_by, ra.decided_at, ra.created_at
		FROM response_actions ra JOIN endpoints ep ON ep.id = ra.endpoint_id `+where+
		` ORDER BY (CASE ra.status WHEN 'pending' THEN 0 WHEN 'executing' THEN 1 ELSE 2 END), ra.created_at DESC LIMIT 100`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ResponseAction{}
	for rows.Next() {
		var ra ResponseAction
		var steps string
		if err := rows.Scan(&ra.ID, &ra.Kind, &ra.EndpointID, &ra.Hostname, &ra.Title, &ra.Detail,
			&ra.Status, &steps, &ra.StepIdx, &ra.Params, &ra.Error,
			&ra.ProposedBy, &ra.DecidedBy, &ra.DecidedAt, &ra.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(steps), &ra.Steps)
		if ra.Steps == nil {
			ra.Steps = []string{}
		}
		out = append(out, ra)
	}
	return out, rows.Err()
}

func (s *DB) InsertResponseAction(ctx context.Context, kind, endpointID, title, detail, stepsJSON, paramsJSON, by string) (string, error) {
	id := uuid.NewString()
	if paramsJSON == "" {
		paramsJSON = "{}"
	}
	_, err := s.sql.ExecContext(ctx, `INSERT INTO response_actions
		(id, kind, endpoint_id, title, detail, status, steps, params, proposed_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)`,
		id, kind, endpointID, title, detail, stepsJSON, paramsJSON, by, Now(), Now())
	if err != nil {
		return "", err
	}
	return id, nil
}

func (s *DB) StartResponseAction(ctx context.Context, id, by string) error {
	ct, err := s.sql.ExecContext(ctx, `UPDATE response_actions
		SET status = 'executing', decided_by = ?, decided_at = ?, updated_at = ?
		WHERE id = ? AND status = 'pending'`, by, Now(), Now(), id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return fmt.Errorf("action not pending")
	}
	return nil
}

func (s *DB) RejectResponseAction(ctx context.Context, id, by string) error {
	ct, err := s.sql.ExecContext(ctx, `UPDATE response_actions
		SET status = 'rejected', decided_by = ?, decided_at = ?, updated_at = ?
		WHERE id = ? AND status = 'pending'`, by, Now(), Now(), id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return fmt.Errorf("action not pending")
	}
	return nil
}

func (s *DB) ResponseActionState(ctx context.Context, id string) (kind string, total, stepIdx int, err error) {
	var steps string
	err = s.sql.QueryRowContext(ctx, `SELECT kind, steps, step_idx
		FROM response_actions WHERE id = ? AND status = 'executing'`, id).
		Scan(&kind, &steps, &stepIdx)
	if err != nil {
		return "", 0, 0, err
	}
	var list []string
	_ = json.Unmarshal([]byte(steps), &list)
	return kind, len(list), stepIdx, nil
}

func (s *DB) BumpResponseStep(ctx context.Context, id string) error {
	_, err := s.sql.ExecContext(ctx, `UPDATE response_actions SET step_idx = step_idx + 1, updated_at = ?
		WHERE id = ? AND status = 'executing'`, Now(), id)
	return err
}

func (s *DB) CompleteResponseAction(ctx context.Context, id string) (kind, endpointID string, err error) {
	if _, err := s.sql.ExecContext(ctx,
		`UPDATE response_actions SET status = 'completed', updated_at = ? WHERE id = ?`, Now(), id); err != nil {
		return "", "", err
	}
	err = s.sql.QueryRowContext(ctx, `SELECT kind, endpoint_id FROM response_actions WHERE id = ?`, id).
		Scan(&kind, &endpointID)
	return kind, endpointID, err
}

func (s *DB) FailResponseAction(ctx context.Context, id, reason string) error {
	_, err := s.sql.ExecContext(ctx,
		`UPDATE response_actions SET status = 'failed', error = ?, updated_at = ? WHERE id = ?`,
		reason, Now(), id)
	return err
}

func (s *DB) ResponseActionParams(ctx context.Context, id string) (json.RawMessage, error) {
	var raw string
	err := s.sql.QueryRowContext(ctx, `SELECT COALESCE(params, '{}') FROM response_actions WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return json.RawMessage(`{}`), err
	}
	if raw == "" {
		raw = "{}"
	}
	return json.RawMessage(raw), nil
}

func (s *DB) SetEndpointIsolated(ctx context.Context, endpointID string, isolated bool) error {
	_, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET isolated = ? WHERE id = ?`, isolated, endpointID)
	return err
}

// LiftIsolation clears the endpoint flag (the API's lift endpoint).
func (s *DB) LiftIsolation(ctx context.Context, endpointID string) error {
	_, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET isolated = 0 WHERE id = ?`, endpointID)
	return err
}

/* ---------------- webhooks ---------------- */

func (s *DB) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, url, secret, kind, active, last_fire, last_code, fire_count
		FROM webhooks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Webhook{}
	for rows.Next() {
		var w Webhook
		if err := rows.Scan(&w.ID, &w.URL, &w.Secret, &w.Kind, &w.Active, &w.LastFire, &w.LastCode, &w.FireCount); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *DB) CreateWebhook(ctx context.Context, url, secret, kind string) (Webhook, error) {
	id := uuid.NewString()
	_, err := s.sql.ExecContext(ctx, `INSERT INTO webhooks (id, url, secret, kind, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, url, secret, kind, Now())
	if err != nil {
		return Webhook{}, err
	}
	ws, err := s.ListWebhooks(ctx)
	if err == nil {
		for _, w := range ws {
			if w.ID == id {
				return w, nil
			}
		}
	}
	return Webhook{ID: id, URL: url, Secret: secret, Kind: kind, Active: true}, nil
}

func (s *DB) DeleteWebhook(ctx context.Context, id string) error {
	ct, err := s.sql.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *DB) WebhookByID(ctx context.Context, id string) (Webhook, error) {
	var w Webhook
	err := s.sql.QueryRowContext(ctx, `SELECT id, url, secret, kind, active, last_fire, last_code, fire_count
		FROM webhooks WHERE id = ?`, id).
		Scan(&w.ID, &w.URL, &w.Secret, &w.Kind, &w.Active, &w.LastFire, &w.LastCode, &w.FireCount)
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// TestWebhook posts a sample detection payload to one webhook (signed exactly
// like real deliveries) and records the attempt. Returns the HTTP status.
func (s *DB) TestWebhook(ctx context.Context, id string) (int, error) {
	w, err := s.WebhookByID(ctx, id)
	if err != nil {
		return 0, err
	}
	payload, err := json.Marshal(map[string]any{
		"kind": "test",
		"at":   time.Now().UTC().Format(time.RFC3339),
		"data": []map[string]any{{
			"id":        "test-" + w.ID[:8],
			"title":     "Kyo EDR webhook test",
			"sev":       "info",
			"hostname":  "this-device",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"message":   "If you can read this in your SOAR, the EDR integration is wired correctly.",
		}},
	})
	if err != nil {
		return 0, err
	}
	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	mac := hmac.New(sha256.New, []byte(w.Secret))
	mac.Write(payload)
	req.Header.Set("X-Aegis-Signature", hex.EncodeToString(mac.Sum(nil)))

	resp, err := client.Do(req)
	code := 0
	if err == nil {
		code = resp.StatusCode
		resp.Body.Close()
	}
	_, _ = s.sql.ExecContext(ctx, `UPDATE webhooks SET last_fire = ?, last_code = ?,
		fire_count = fire_count + 1 WHERE id = ?`, Now(), code, w.ID)
	if err != nil {
		return 0, err
	}
	if code >= 300 {
		return code, fmt.Errorf("endpoint returned HTTP %d", code)
	}
	return code, nil
}

// NotifyWebhooks delivers a detection payload to every active webhook of the
// given kind, HMAC-signed. Best effort: failures are logged, never fatal.
func (s *DB) NotifyWebhooks(ctx context.Context, kind string, payload any) {
	ws, err := s.ListWebhooks(ctx)
	if err != nil {
		return
	}
	body, err := json.Marshal(map[string]any{"kind": kind, "at": time.Now().UTC().Format(time.RFC3339), "data": payload})
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, w := range ws {
		if !w.Active || w.Kind != kind {
			continue
		}
		go func(w Webhook, body []byte) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, "POST", w.URL, bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			mac := hmac.New(sha256.New, []byte(w.Secret))
			mac.Write(body)
			req.Header.Set("X-Aegis-Signature", hex.EncodeToString(mac.Sum(nil)))
			resp, err := client.Do(req)
			code := 0
			if err == nil {
				code = resp.StatusCode
				resp.Body.Close()
			}
			_, _ = s.sql.ExecContext(ctx, `UPDATE webhooks SET last_fire = ?, last_code = ?,
				fire_count = fire_count + 1 WHERE id = ?`, Now(), code, w.ID)
			if err != nil || code >= 300 {
				log.Printf("webhook %s: code=%d err=%v", w.URL, code, err)
			}
		}(w, body)
	}
}

/* ---------------- bench ---------------- */

// BenchIngest inserts N synthetic-flagged events in one batch and reports
// throughput. Lab benchmarking only.
func (s *DB) BenchIngest(ctx context.Context, endpointID string, n int) (BenchResult, error) {
	if n <= 0 {
		n = 1000
	}
	if n > 50000 {
		n = 50000
	}
	start := time.Now()
	now := FromTime(time.Now())
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return BenchResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events (endpoint_id, ts, type, label, payload, is_synthetic, ingested_at)
		 VALUES (?, ?, 'bench_event', ?, '{"bench":true}', 1, ?)`)
	if err != nil {
		return BenchResult{}, err
	}
	defer stmt.Close()
	for i := 0; i < n; i++ {
		if _, err := stmt.ExecContext(ctx, endpointID, now, fmt.Sprintf("benchmark record %d", i), now); err != nil {
			return BenchResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return BenchResult{}, err
	}
	ms := float64(time.Since(start).Microseconds()) / 1000
	return BenchResult{Events: n, DurationMs: ms, EventsPerSec: float64(n) / (ms / 1000), EndpointID: endpointID}, nil
}
