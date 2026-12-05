package store

// Entity model (Phase 1 XDR foundation): users, IPs and domains as
// first-class graph nodes. touchEntitiesTx upserts the entities an event
// touches (inside the ingest transaction); queries serve the Entities page
// and cross-domain correlation.

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/google/uuid"
)

// touchEntitiesTx upserts each entity key ("type:key") inside the caller's
// transaction: first insert stamps first_seen; later touches move last_seen.
// The full prefixed key is stored (type duplicates the prefix for filtering).
func touchEntitiesTx(ctx context.Context, tx *sql.Tx, keys []string, at time.Time) error {
	now := FromTime(at)
	for _, key := range keys {
		parts := strings.SplitN(key, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO entities (id, type, key, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET last_seen = excluded.last_seen`,
			uuid.NewString(), parts[0], key, now, now); err != nil {
			return err
		}
	}
	return nil
}

// ListEntities returns entities, optionally filtered by type and a key
// substring, newest-touched first. Entity is an alias of the lab type so the
// service satisfies backend's api.Store interface.
func (s *DB) ListEntities(ctx context.Context, etype, q string, limit int) ([]Entity, error) {
	where := "WHERE TRUE"
	args := []any{}
	if etype != "" {
		where += " AND type = ?"
		args = append(args, etype)
	}
	if q != "" {
		where += " AND key LIKE ?"
		args = append(args, "%"+strings.ToLower(q)+"%")
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.sql.QueryContext(ctx,
		`SELECT id, type, key, first_seen, last_seen, risk FROM entities
		 `+where+` ORDER BY last_seen DESC LIMIT ?`, append(args, limit)...)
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
		if t, perr := ParseTime(e.FirstSeen); perr == nil {
			e.FirstSeen = t.UTC().Format(time.RFC3339)
		}
		if t, perr := ParseTime(e.LastSeen); perr == nil {
			e.LastSeen = t.UTC().Format(time.RFC3339)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EntityEvents returns recent events linked to one entity key.
func (s *DB) EntityEvents(ctx context.Context, key string, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.sql.QueryContext(ctx,
		`SELECT endpoint_id, ts, type, label, payload FROM events
		 WHERE entity_keys LIKE ? ORDER BY ts DESC LIMIT ?`,
		`%"`+key+`"%`, limit)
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
