package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

/* ---------------- response actions ---------------- */

type ResponseAction struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	EndpointID string          `json:"endpointId"`
	Hostname   string          `json:"hostname"`
	Title      string          `json:"title"`
	Detail     string          `json:"detail"`
	Status     string          `json:"status"`
	Steps      []string        `json:"steps"`
	StepIdx    int             `json:"stepIdx"`
	Params     json.RawMessage `json:"params,omitempty"` // kind-specific targets (pid, path, username...)
	Error      string          `json:"error,omitempty"`  // real-execution failure reason
	ProposedBy string          `json:"proposedBy"`
	DecidedBy  *string `json:"decidedBy,omitempty"`
	DecidedAt  *string `json:"decidedAt,omitempty"`
	CreatedAt  string  `json:"createdAt"`
}

func (s *Store) ListResponseActions(ctx context.Context, status string) ([]ResponseAction, error) {
	where := "WHERE TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += " AND ra.status = $1"
	}
	rows, err := s.Pool.Query(ctx, `SELECT ra.id, ra.kind, ra.endpoint_id, ep.hostname, ra.title,
		ra.detail, ra.status, ra.steps, ra.step_idx, COALESCE(ra.params::text, '{}'), COALESCE(ra.error, ''),
		ra.proposed_by, ra.decided_by, ra.decided_at::text, ra.created_at::text
		FROM response_actions ra JOIN endpoints ep ON ep.id = ra.endpoint_id `+where+
		` ORDER BY (CASE ra.status WHEN 'pending' THEN 0 WHEN 'executing' THEN 1 ELSE 2 END), ra.created_at DESC LIMIT 100`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ResponseAction{}
	for rows.Next() {
		var ra ResponseAction
		var steps []byte
		if err := rows.Scan(&ra.ID, &ra.Kind, &ra.EndpointID, &ra.Hostname, &ra.Title, &ra.Detail,
			&ra.Status, &steps, &ra.StepIdx, &ra.Params, &ra.Error,
			&ra.ProposedBy, &ra.DecidedBy, &ra.DecidedAt, &ra.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(steps, &ra.Steps)
		out = append(out, ra)
	}
	return out, rows.Err()
}

/* ---------------- webhooks ---------------- */

type Webhook struct {
	ID        string  `json:"id"`
	URL       string  `json:"url"`
	Secret    string  `json:"secret,omitempty"`
	Kind      string  `json:"kind"`
	Active    bool    `json:"active"`
	LastFire  *string `json:"lastFire,omitempty"`
	LastCode  *int    `json:"lastCode,omitempty"`
	FireCount int     `json:"fireCount"`
}

func (s *Store) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, url, secret, kind, active, last_fire::text, last_code, fire_count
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

func (s *Store) CreateWebhook(ctx context.Context, url, secret, kind string) (Webhook, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO webhooks (url, secret, kind) VALUES ($1, $2, $3) RETURNING id`,
		url, secret, kind).Scan(&id)
	if err != nil {
		return Webhook{}, err
	}
	ws, err := s.ListWebhooks(ctx)
	for _, w := range ws {
		if w.ID == id {
			return w, nil
		}
	}
	return Webhook{ID: id, URL: url, Secret: secret, Kind: kind, Active: true}, nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id string) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM webhooks WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// NotifyWebhooks delivers a detection payload to every active webhook of the
// given kind, HMAC-signed. Best effort: failures are logged, never fatal.
func (s *Store) NotifyWebhooks(ctx context.Context, kind string, payload any) {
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
			_, _ = s.Pool.Exec(ctx, `UPDATE webhooks SET last_fire = now(), last_code = $2,
				fire_count = fire_count + 1 WHERE id = $1`, w.ID, code)
			if err != nil || code >= 300 {
				log.Printf("webhook %s: code=%d err=%v", w.URL, code, err)
			}
		}(w, body)
	}
}

/* ---------------- bench ---------------- */

type BenchResult struct {
	Events       int     `json:"events"`
	DurationMs   float64 `json:"durationMs"`
	EventsPerSec float64 `json:"eventsPerSec"`
	EndpointID   string  `json:"endpointId"`
}

// BenchIngest inserts N synthetic-flagged events in one CopyFrom batch and
// reports throughput. Lab benchmarking only.
func (s *Store) BenchIngest(ctx context.Context, endpointID string, n int) (BenchResult, error) {
	if n <= 0 {
		n = 1000
	}
	if n > 50000 {
		n = 50000
	}
	start := time.Now()
	rows := make([][]any, 0, n)
	now := time.Now()
	for i := 0; i < n; i++ {
		rows = append(rows, []any{endpointID, now, "bench_event",
			fmt.Sprintf("benchmark record %d", i), []byte(`{"bench":true}`), true})
	}
	if _, err := s.Pool.CopyFrom(ctx, pgx.Identifier{"events"},
		[]string{"endpoint_id", "ts", "type", "label", "payload", "is_synthetic"}, pgx.CopyFromRows(rows)); err != nil {
		return BenchResult{}, err
	}
	ms := float64(time.Since(start).Microseconds()) / 1000
	return BenchResult{Events: n, DurationMs: ms, EventsPerSec: float64(n) / (ms / 1000), EndpointID: endpointID}, nil
}
