package store

// Entity model (Phase 1 XDR foundation) - pgx twin of the service store's
// entities.go: users, IPs and domains as first-class graph nodes.

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// touchEntities upserts every entity key touched by an ingest batch.
func (s *Store) touchEntities(ctx context.Context, keys map[string]bool, now time.Time) error {
	batch := &pgx.Batch{}
	for k := range keys {
		parts := strings.SplitN(k, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			continue
		}
		batch.Queue(`INSERT INTO entities (type, key, first_seen, last_seen) VALUES ($1, $2, $3, $3)
			ON CONFLICT(key) DO UPDATE SET last_seen = $3`, parts[0], parts[1], now)
	}
	if batch.Len() == 0 {
		return nil
	}
	return s.Pool.SendBatch(ctx, batch).Close()
}

// Entity is one graph node for the Entities page and correlation.
type Entity struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Key       string `json:"key"`
	FirstSeen string `json:"firstSeen"`
	LastSeen  string `json:"lastSeen"`
	Risk      int    `json:"risk"`
}

// ListEntities returns entities, optionally filtered by type and a key
// substring, newest-touched first.
func (s *Store) ListEntities(ctx context.Context, etype, q string, limit int) ([]Entity, error) {
	where := "WHERE TRUE"
	args := []any{}
	if etype != "" {
		args = append(args, etype)
		where += " AND type = $" + itoa(len(args))
	}
	if q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where += " AND key LIKE $" + itoa(len(args))
	}
	if limit <= 0 {
		limit = 200
	}
	args = append(args, limit)
	rows, err := s.Pool.Query(ctx,
		`SELECT id::text, type, key, first_seen::text, last_seen::text, risk FROM entities
		 `+where+` ORDER BY last_seen DESC LIMIT $`+itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entity{}
	for rows.Next() {
		var e Entity
		if err := rows.Scan(&e.ID, &e.Type, &e.Key, &e.FirstSeen, &e.LastSeen, &e.Risk); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EntityEvents returns recent events linked to one entity key (jsonb
// containment against events.entity_keys).
func (s *Store) EntityEvents(ctx context.Context, key string, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	probe, _ := json.Marshal([]string{key})
	rows, err := s.Pool.Query(ctx,
		`SELECT e.endpoint_id, e.ts::text, e.type, e.label, e.payload FROM events e
		 WHERE e.entity_keys @> $1::jsonb ORDER BY e.ts DESC LIMIT $2`,
		string(probe), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.EndpointID, &e.TS, &e.Type, &e.Label, &e.Payload); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// itoa avoids importing strconv for one call site style used here.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
